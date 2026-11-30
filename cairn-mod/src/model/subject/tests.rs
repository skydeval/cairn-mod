use sqlx::PgPool;

use super::*;

const DID: &str = "did:plc:examplerecordsaaaaaaaaaa";

#[test]
fn the_subject_did_bound_is_what_atproto_resolves() {
    let host = format!("{}.example", "a".repeat(63));
    for ok in [
        DID,
        "did:web:pds.example",
        "did:web:PDS.Example",
        "did:web:localhost%3A8443",
        &format!("did:web:{host}"),
    ] {
        assert!(did_in_subject_bound(ok), "{ok}");
    }
    let long_label = format!("did:web:{}.example", "a".repeat(64));
    let long_host = format!("did:web:{}", vec!["a".repeat(63); 5].join("."));
    for bad in [
        "did:plc:short",
        "did:plc:Z72I7HDYNMK6R22Z27H6TVUR",
        "did:plc:z72i7hdynmk6r22z27h6tvu1",
        "did:web:ex%61mple.com",
        "did:web:pds.example%2Fpath",
        "did:web:pds.example:path",
        "did:web:pds_x.example",
        "did:web:pds.example%3A123456",
        "did:web:",
        "did:web:a..example",
        "did:key:zQ3sh",
        "did:example:123",
        long_label.as_str(),
        long_host.as_str(),
    ] {
        assert!(!did_in_subject_bound(bad), "{bad}");
    }
}

#[test]
fn every_live_constructor_takes_the_did_bound() {
    for did in ["did:example:123", "did:web:ex%61mple.com", "did:plc:short"] {
        assert_eq!(
            Subject::account(did),
            Err(SubjectError::UnsupportedDid),
            "{did}"
        );
        assert_eq!(
            Subject::record(&format!("at://{did}/app.bsky.feed.post/3kabc")),
            Err(SubjectError::UnsupportedDid),
            "{did}"
        );
        assert_eq!(
            Subject::message(did, "c", "m"),
            Err(SubjectError::UnsupportedDid)
        );
        assert_eq!(Subject::convo(did, "c"), Err(SubjectError::UnsupportedDid));
        // Read-side parsing and stored rows take no bound.
        assert_eq!(Subject::parse_stored(did).unwrap().did(), did);
    }
    let e: XrpcError = SubjectError::UnsupportedDid.into();
    assert_eq!(e.status().as_u16(), 400);
    assert_eq!(e.body().error, "InvalidRequest");
    assert_eq!(e.body().message.as_deref(), Some("unsupported DID method"));
    assert_eq!(Subject::account("bsky.app"), Err(SubjectError::InvalidDid));
}

#[test]
fn the_record_key_and_nsid_limits_hold() {
    let ok = format!("at://{DID}/app.bsky.feed.post/{}", "a".repeat(512));
    assert!(Subject::record(&ok).is_ok());
    let long_key = format!("at://{DID}/app.bsky.feed.post/{}", "a".repeat(513));
    assert!(matches!(
        Subject::record(&long_key),
        Err(SubjectError::InvalidUri(_))
    ));
    for bad_key in ["a b", "a@b", "."] {
        let uri = format!("at://{DID}/app.bsky.feed.post/{bad_key}");
        assert!(Subject::record(&uri).is_err(), "{bad_key}");
    }
    // An NSID's name segment is at most 63 characters.
    let long_name = format!("com.example.{}", "a".repeat(64));
    assert_eq!(
        moderable_collection(&long_name),
        Err(SubjectError::UnknownCollection)
    );
    let long_nsid = format!("{}.x", vec!["a".repeat(63); 5].join("."));
    assert!(long_nsid.len() > 317);
    assert_eq!(
        moderable_collection(&long_nsid),
        Err(SubjectError::UnknownCollection)
    );
}

#[test]
fn account_subject() {
    let s = Subject::account(DID).unwrap();
    assert_eq!(s.kind(), &SubjectKind::Account);
    assert_eq!(s.status_key(), StatusKey::new(DID, "", ""));
    assert_eq!(s.label_target().as_deref(), Some(DID));
    assert_eq!(s.to_param(), DID);
    assert_eq!(
        s.enforceable(),
        Some(Enforceable::Account { did: DID.into() })
    );
}

#[test]
fn moderable_record_subjects() {
    let s = Subject::record(&format!("at://{DID}/{POST_PRIVATE}/3kabc")).unwrap();
    assert!(s.is_kryphocron_post());
    assert_eq!(s.did(), DID);
    assert_eq!(
        s.status_key(),
        StatusKey::new(DID, &format!("{POST_PRIVATE}/3kabc"), "")
    );
    assert_eq!(s.to_param(), format!("at://{DID}/{POST_PRIVATE}/3kabc"));
    for collection in PUBLIC_MODERABLE.into_iter().chain([
        "app.bsky.feed.like",
        "app.bsky.graph.follow",
        "app.bsky.labeler.service",
        // Any other NSID is a public record collection too.
        "chat.bsky.actor.declaration",
        "chat.bsky.convo.defs",
        "app.bskyx.feed.post",
        "com.example.thing",
    ]) {
        let s = Subject::record(&format!("at://{DID}/{collection}/self")).unwrap();
        let SubjectKind::Record(r) = s.kind() else {
            panic!("{s:?}");
        };
        assert_eq!(r.tier(), CollectionTier::Public);
        assert!(!s.is_kryphocron_post());
    }
}

#[test]
fn the_excluded_collections_are_unknown_collection() {
    for nsid in [
        "tools.kryphocron.feed.postPublic",
        "tools.kryphocron.feed.like",
        "tools.kryphocron.graph.block",
        "tools.kryphocron.policy.audience",
        "app.nearhorizon.feed.post",
        "app.nearhorizon.actor.profile",
        "chat.bsky.convo",
        "chat.bsky.convo.message",
    ] {
        assert_eq!(
            moderable_collection(nsid),
            Err(SubjectError::UnknownCollection),
            "{nsid}"
        );
        assert_eq!(
            Subject::record(&format!("at://{DID}/{nsid}/3kabc")),
            Err(SubjectError::UnknownCollection),
            "{nsid}"
        );
    }
    let e: XrpcError = SubjectError::UnknownCollection.into();
    assert_eq!(e.status().as_u16(), 400);
    assert_eq!(e.body().error, "UnknownCollection");
}

#[test]
fn the_tier_guard_agrees_with_the_registry() {
    let kryphocron = Nsid::new(POST_PRIVATE).unwrap();
    assert!(matches!(Tier::from_nsid(&kryphocron), Ok(Tier::Private)));
    let public = Nsid::new("tools.kryphocron.feed.postPublic").unwrap();
    assert!(matches!(Tier::from_nsid(&public), Ok(Tier::Public)));
}

#[test]
fn malformed_uris_are_invalid_request() {
    for uri in [
        "https://bsky.app/profile/x",
        &format!("at://{DID}"),
        &format!("at://{DID}/app.bsky.feed.post"),
        "at://bsky.app/app.bsky.feed.post/3kabc",
        &format!("at://{DID}/app.bsky.feed.post/3kabc#/frag"),
    ] {
        let e = Subject::record(uri).unwrap_err();
        assert!(matches!(e, SubjectError::InvalidUri(_)), "{uri}: {e:?}");
        let x: XrpcError = e.into();
        assert_eq!(x.body().error, "InvalidRequest");
    }
}

#[test]
fn chat_subjects_take_ozones_keys() {
    let m = Subject::message(DID, "c1", "m1").unwrap();
    assert_eq!(
        m.status_key(),
        StatusKey::new(DID, "chat.bsky.convo.message/m1", "c1")
    );
    assert_eq!(m.report_key(), ReportKey::message(DID, "m1", Some("c1")));
    assert_eq!(m.label_target(), None);
    assert_eq!(m.enforceable(), None);
    assert_eq!(
        m.to_param(),
        format!("at://{DID}/chat.bsky.convo.message/m1")
    );
    assert_eq!(m.convo_param(), Some("c1"));
    let s = m.storage();
    assert_eq!(s.subject_type, SubjectType::Message);
    assert_eq!(s.record_path, "chat.bsky.convo.message/m1");
    assert_eq!(s.uri, None);
    assert_eq!(s.convo_id.as_deref(), Some("c1"));
    assert_eq!(s.message_id.as_deref(), Some("m1"));

    let c = Subject::convo(DID, "c1").unwrap();
    assert_eq!(c.status_key(), StatusKey::new(DID, "", "c1"));
    assert_eq!(c.status_key().kind(), SubjectType::Convo);
    assert_eq!(c.label_target().as_deref(), Some(DID));
    assert_eq!(c.enforceable(), None);
    assert_eq!(c.to_param(), format!("at://{DID}/chat.bsky.convo/c1"));

    // A conversation with convo id '' shares the account's status row,
    // which reads as the account's.
    let empty = Subject::convo(DID, "").unwrap();
    assert_eq!(empty.status_key(), StatusKey::new(DID, "", ""));
    assert_eq!(empty.status_key().kind(), SubjectType::Account);
    assert_eq!(empty.storage().subject_type, SubjectType::Convo);
    assert_eq!(empty.storage().convo_id.as_deref(), Some(""));
}

#[test]
fn an_empty_message_id_is_the_account_with_no_convo_id_and_refused_with_one() {
    assert_eq!(
        Subject::message(DID, "c1", ""),
        Err(SubjectError::EmptyMessageId)
    );
    let e: XrpcError = SubjectError::EmptyMessageId.into();
    assert_eq!(
        e.body().message.as_deref(),
        Some("messageId must not be empty")
    );
    let m = Subject::message(DID, "", "").unwrap();
    // Checked as the message it is ...
    assert!(matches!(m.kind(), SubjectKind::Message { .. }));
    assert_eq!(m.enforceable(), None);
    // ... and stored as the account.
    assert_eq!(m.status_key(), StatusKey::new(DID, "", ""));
    assert_eq!(m.report_key(), ReportKey::account(DID));
    let s = m.storage();
    assert_eq!(s.subject_type, SubjectType::Account);
    assert_eq!((s.convo_id, s.message_id), (None, None));
}

#[test]
fn subject_strings_round_trip() {
    for s in [
        Subject::account(DID).unwrap(),
        Subject::record(&format!("at://{DID}/app.bsky.feed.post/3kabc")).unwrap(),
        Subject::message(DID, "c1", "m1").unwrap(),
        Subject::message(DID, "", "m1").unwrap(),
        Subject::convo(DID, "c1").unwrap(),
    ] {
        let back = Subject::parse_live(&s.to_param(), s.convo_param()).unwrap();
        assert_eq!(back, s);
    }
    // A synthetic message URI read leniently carries no convo id.
    let m = Subject::parse_stored(&format!("at://{DID}/chat.bsky.convo.message/m1")).unwrap();
    assert_eq!(
        m.kind(),
        &SubjectKind::Message {
            convo_id: String::new(),
            message_id: "m1".into()
        }
    );
    assert_eq!(
        ReportKey::from_param(&format!("at://{DID}/chat.bsky.convo.message/m1")).unwrap(),
        ReportKey::message(DID, "m1", None)
    );
    // An excluded collection is found by its own string on the read side.
    let r = Subject::parse_stored(&format!("at://{DID}/app.nearhorizon.feed.post/1")).unwrap();
    assert!(matches!(r.kind(), SubjectKind::Record(_)));
}

#[test]
fn stored_subjects_are_rebuilt_without_a_check() {
    let long = format!("did:web:{}", "a".repeat(1900));
    let s = Subject::from_stored(SubjectType::Account, &long, "", None, None, None);
    assert_eq!(s.did(), long);
    let uri = format!("at://{long}/app.nearhorizon.feed.post/1");
    let r = Subject::from_stored(SubjectType::Record, &long, "", Some(&uri), None, None);
    assert_eq!(
        r.status_key(),
        StatusKey::new(&long, "app.nearhorizon.feed.post/1", "")
    );
    let m = Subject::from_stored(
        SubjectType::Message,
        DID,
        "chat.bsky.convo.message/m1",
        None,
        Some("c1"),
        None,
    );
    assert_eq!(m, Subject::message(DID, "c1", "m1").unwrap());
    assert_eq!(stored_record_path("at://did:x:y/c.d.e/k"), "c.d.e/k");
    assert_eq!(
        Enforceable::from_enforcement_row(&long, Some(&uri)),
        Enforceable::Record {
            did: long.clone(),
            uri: uri.clone(),
            path: "app.nearhorizon.feed.post/1".into()
        }
    );
}

#[test]
fn status_keys_give_their_kind_and_subject() {
    for s in [
        Subject::account(DID).unwrap(),
        Subject::record(&format!("at://{DID}/app.bsky.feed.post/3kabc")).unwrap(),
        Subject::message(DID, "c1", "m1").unwrap(),
        Subject::convo(DID, "c1").unwrap(),
    ] {
        assert_eq!(s.status_key().to_subject(), s);
    }
}

#[test]
fn an_event_renders_as_ozones_subject_from_event_row() {
    let meta = serde_json::json!({"convoId": "c9"});
    let m = EventKey::new(
        DID,
        SubjectType::Message,
        "chat.bsky.convo.message/m1",
        None,
        Some("m1"),
        None,
    );
    assert_eq!(
        m.view_subject(&meta),
        Subject::message(DID, "c9", "m1").unwrap()
    );
    assert_eq!(
        m.view_subject(&serde_json::json!({})),
        Subject::message(DID, "", "m1").unwrap()
    );
    let empty = EventKey::new(DID, SubjectType::Convo, "", None, None, Some(""));
    assert_eq!(empty.view_subject(&meta), Subject::account(DID).unwrap());
    let marked = EventKey::new(DID, SubjectType::Convo, "", None, None, Some("c1"));
    assert_eq!(
        marked.view_subject(
            &serde_json::json!({"ozoneSubjectType": "chat.bsky.convo.defs#messageRef"})
        ),
        Subject::account(DID).unwrap()
    );
    assert_eq!(
        marked.view_subject(&meta),
        Subject::convo(DID, "c1").unwrap()
    );
    // A record event on a synthetic conversation URI folds into the
    // conversation's status.
    let uri = format!("at://{DID}/chat.bsky.convo/c1");
    let r = EventKey::new(
        DID,
        SubjectType::Record,
        "chat.bsky.convo/c1",
        Some(&uri),
        None,
        None,
    );
    assert_eq!(r.status_key(), StatusKey::new(DID, "", "c1"));
}

#[test]
fn a_stored_reports_kind_is_ozones_router_order() {
    let k =
        |p: &str, c: Option<&str>, m: Option<&str>| ReportKey::from_columns(DID, p, c, m).kind();
    assert_eq!(k("", None, None), SubjectType::Account);
    assert_eq!(k("app.bsky.feed.post/1", None, None), SubjectType::Record);
    assert_eq!(k("", Some("c"), Some("m")), SubjectType::Message);
    assert_eq!(k("", None, Some("m")), SubjectType::Message);
    assert_eq!(k("", Some("c"), None), SubjectType::Convo);
    assert_eq!(k("", Some(""), None), SubjectType::Account);
}

#[test]
fn predicates_number_and_bind_their_parameters() {
    let p = StatusKey::new(DID, "app.bsky.feed.post/1", "").pred("s");
    let sql = p.render(2);
    assert!(
        sql.starts_with("s.did = $2 AND left(s.record_path, 64) = left($3, 64)"),
        "{sql}"
    );
    assert!(
        sql.contains(
            "left(s.convo_id, 64) = '' AND cairn_key_digest(s.convo_id) = cairn_key_digest('')"
        ),
        "{sql}"
    );
    assert_eq!(p.params(), 4);
}

#[test]
fn cut_counts_characters() {
    assert_eq!(cut("aé😀b", 3), "aé😀");
    assert_eq!(cut("ab", 64), "ab");
}

/// The helpers' Rust twins agree with the server's: the digest and the
/// cut, on multibyte text and a backslash.
#[crate::testing::cairn_test]
async fn key_digest_and_cut_agree_with_the_server(pool: PgPool) {
    for s in [
        "",
        "a",
        "é😀\\x",
        "\\\\",
        "chat.bsky.convo.message/ü",
        "\\x41",
    ] {
        let (digest, left): (Vec<u8>, String) =
            sqlx::query_as("SELECT cairn_key_digest($1), left($1, 3)")
                .bind(s)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(digest, key_digest(s), "{s:?}");
        assert_eq!(left, cut(s, 3), "{s:?}");
    }
}

/// Every key predicate finds the row it describes and no other, in a
/// table holding an account, a record, a message and conversations of one
/// DID.
#[crate::testing::cairn_test]
async fn the_status_key_tells_every_kind_apart(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let labeler = 1_i64;
    let subjects = [
        Subject::account(DID).unwrap(),
        Subject::record(&format!("at://{DID}/app.bsky.feed.post/3kabc")).unwrap(),
        Subject::message(DID, "c1", "m1").unwrap(),
        Subject::convo(DID, "c1").unwrap(),
        Subject::convo(DID, "c2").unwrap(),
    ];
    for s in &subjects {
        let key = s.status_key();
        let [did, path, convo] = key.columns();
        sqlx::query(
            "INSERT INTO moderation_subject_status
                 (did, record_path, convo_id, review_state, created_at, updated_at, labeler_id)
             VALUES ($1, $2, $3, 'open', clock_timestamp(), clock_timestamp(), $4)",
        )
        .bind(did)
        .bind(path)
        .bind(convo)
        .bind(labeler)
        .execute(&pool)
        .await
        .unwrap();
    }
    for s in &subjects {
        let key = s.status_key();
        let p = key.pred("");
        let rows: Vec<StatusKey> = p
            .bind(sqlx::query_as(&format!(
                "SELECT {} FROM moderation_subject_status WHERE {}",
                keys::STATUS_KEY_COLUMNS,
                p.render(1)
            )))
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(rows, vec![key.clone()], "{s}");
    }
    let accounts: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM moderation_subject_status WHERE did = $1 AND {}",
        sql::account_status_sql("")
    ))
    .bind(DID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(accounts, 1);
}

/// An Umbrae post's URI: a `tools.umbrae.post` by [`AUTHOR_H`] in a group
/// [`OWNER_H`] owns.
const OWNER_H: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
const AUTHOR_H: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";

fn umbrae() -> String {
    format!(
        "at:space/{OWNER_H}/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR_H}/tools.umbrae.post/3kpostaaaaaa2"
    )
}

/// [`umbrae`] in the old spelling.
fn legacy() -> String {
    format!(
        "at://{OWNER_H}/space/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR_H}/tools.umbrae.post/3kpostaaaaaa2"
    )
}

/// The old and new spellings of one Umbrae post are one subject: the same
/// keys, the same stored columns, the same label URI and link, all in the
/// new form, whether it came in, was stored, or is an event row's.
#[test]
fn both_spellings_of_an_umbrae_post_are_one_subject() {
    let new = Subject::umbrae_screen(&umbrae()).unwrap();
    let old = Subject::umbrae_screen(&legacy()).unwrap();
    assert_eq!(old, new);
    assert_eq!(old.status_key(), StatusKey::new(AUTHOR_H, &umbrae(), ""));
    assert_eq!(old.report_key(), new.report_key());
    assert_eq!(old.storage(), new.storage());
    assert_eq!(old.to_param(), umbrae());
    let stored = Subject::from_stored(
        SubjectType::Record,
        AUTHOR_H,
        &legacy(),
        Some(&legacy()),
        None,
        None,
    );
    assert_eq!(stored, new);
    // An event row written with the old spelling reads as the post, and a
    // lookup of the post's events matches either spelling.
    let ev = keys::EventKey::new(
        AUTHOR_H,
        SubjectType::Record,
        &legacy(),
        Some(&legacy()),
        None,
        None,
    );
    assert_eq!(ev.to_subject(), new);
    assert_eq!(ev.status_key(), new.status_key());
    assert_eq!(ev.event_match(), new.event_key());
    let pred = new.event_key().pred("");
    assert_eq!(pred.params(), 8, "{}", pred.render(1));
    assert!(pred.render(1).contains(" OR "), "{}", pred.render(1));
    #[cfg(feature = "umbrae")]
    {
        let live = Subject::umbrae(&legacy()).unwrap();
        assert_eq!(live, Subject::umbrae(&umbrae()).unwrap());
        assert_eq!(live.label_target(), Some(umbrae()));
        assert_eq!(Subject::parse_live(&legacy(), None).unwrap(), live);
        assert_eq!(Subject::parse_live(&umbrae(), None).unwrap(), live);
    }
}

/// A public subject's event lookup is unchanged: one path, no `OR`.
#[test]
fn a_public_event_lookup_has_one_spelling() {
    let s = Subject::record(&format!("at://{DID}/app.bsky.feed.post/3k")).unwrap();
    let pred = s.event_key().pred("");
    assert!(!pred.render(1).contains(" OR "), "{}", pred.render(1));
}

#[test]
fn the_sql_family_test_is_the_core_one() {
    assert_eq!(UMBRAE_URI_SQL, umbrae_uri::family_sql("uri"));
    assert_eq!(umbrae_uri_sql("e.uri"), umbrae_uri::family_sql("e.uri"));
}

#[test]
fn read_tier_answers_umbrae_for_well_formed_and_malformed_umbrae_uris() {
    assert_eq!(read_tier(&umbrae()), ReadTier::Umbrae);
    assert_eq!(read_tier(&legacy()), ReadTier::Umbrae);
    for malformed in [
        format!("at:space/{OWNER_H}"),
        format!("AT:SPACE/{OWNER_H}/tools.umbrae.space/3k"),
        "at:space".to_owned(),
        format!("at://{OWNER_H}/space/x"),
        format!("at://{OWNER_H}/space"),
        format!("at:space/{OWNER_H}/"),
        format!("at:space/{OWNER_H}/x"),
        format!("at:space/{OWNER_H}/tools.umbrae.space/3k/{AUTHOR_H}/tools.umbrae.post/a$b"),
        format!("at:space/{OWNER_H}/tools.umbrae.space/3k/handle.example/tools.umbrae.post/3k"),
        format!("{}?x=1", umbrae()),
    ] {
        assert_eq!(read_tier(&malformed), ReadTier::Umbrae, "{malformed}");
        assert!(UmbraeUri::parse(&malformed).is_none(), "{malformed}");
    }
    assert_eq!(
        read_tier(&format!("at://{DID}/{POST_PRIVATE}/3k")),
        ReadTier::Kryphocron
    );
    for public in [
        format!("at://{DID}/app.bsky.feed.post/3k"),
        format!("at://{DID}/space.example.thing/3k"),
        format!("at://{DID}/spacex.example.thing/3k"),
        DID.to_owned(),
    ] {
        assert_eq!(read_tier(&public), ReadTier::Public, "{public}");
    }
}

#[test]
fn an_umbrae_uri_is_never_a_record_or_a_read_side_parameter() {
    let uri = umbrae();
    assert_eq!(Subject::record(&uri), Err(SubjectError::UnknownCollection));
    assert!(Subject::parse_stored(&uri).is_err());
    assert!(keys::ReportKey::from_param(&uri).is_err());
}

#[test]
fn umbrae_uri_debug_prints_no_uri() {
    let h = UmbraeUri::from_stored(&umbrae(), AUTHOR_H);
    assert_eq!(format!("{h:?}"), "UmbraeUri(…)");
    let s = Subject::umbrae_screen(&umbrae()).unwrap();
    assert!(!format!("{s:?}").contains("3kpostaaaaaa2"), "{s:?}");
    assert!(!format!("{:?}", s.kind()).contains("space"));
}

#[test]
fn an_umbrae_subject_is_keyed_by_its_author_and_full_uri_and_never_enforced() {
    let uri = umbrae();
    let s = Subject::umbrae_screen(&uri).unwrap();
    assert_eq!(s.did(), AUTHOR_H);
    assert_eq!(s.status_key(), StatusKey::new(AUTHOR_H, &uri, ""));
    assert_eq!(s.report_key(), ReportKey::record(AUTHOR_H, &uri));
    let st = s.storage();
    assert_eq!(st.subject_type, SubjectType::Record);
    assert_eq!(st.record_path, uri);
    assert_eq!(st.uri.as_deref(), Some(uri.as_str()));
    assert!(s.enforceable().is_none());
    assert!(!s.is_kryphocron_post());
    assert_eq!(s.read_tier(), ReadTier::Umbrae);
    // The stored row reads back as the Umbrae post.
    let back = Subject::from_stored(SubjectType::Record, AUTHOR_H, &uri, Some(&uri), None, None);
    assert_eq!(back, s);
    // Open (labelled at its own URI) only in a build with Umbrae support;
    // closed everywhere else, and every live parse refuses it.
    let open = cfg!(feature = "umbrae");
    assert_eq!(s.umbrae_uri().unwrap().is_open(), open);
    assert_eq!(s.label_target(), open.then(|| uri.clone()));
    assert_eq!(Subject::umbrae(&uri).is_ok(), open);
    assert_eq!(Subject::parse_live(&uri, None).is_ok(), open);
    // A stored path whose author is not the row's DID is closed.
    let other = Subject::from_stored(SubjectType::Record, DID, &uri, Some(&uri), None, None);
    assert!(!other.umbrae_uri().unwrap().is_open());
    assert!(other.label_target().is_none());
}

#[cfg(feature = "umbrae")]
#[test]
fn only_a_post_in_an_umbrae_group_is_moderable() {
    let like = umbrae().replace("tools.umbrae.post", "tools.umbrae.like");
    assert_eq!(Subject::umbrae(&like), Err(SubjectError::UnknownCollection));
    let group = umbrae().replace("tools.umbrae.space", "app.example.group");
    assert_eq!(
        Subject::umbrae(&group),
        Err(SubjectError::UnknownCollection)
    );
    // The family test agrees with Umbrae's own.
    for u in [
        umbrae(),
        like,
        group,
        format!("at://{DID}/app.bsky.feed.post/3k"),
    ] {
        assert_eq!(is_umbrae_uri(&u), umbrae_core::uri::is_space_uri(&u), "{u}");
    }
}

#[crate::testing::cairn_test]
async fn umbrae_uri_sql_is_the_family_test(pool: PgPool) {
    for (uri, want) in [
        (umbrae(), true),
        (legacy(), true),
        ("at:space".to_owned(), true),
        ("AT:Space/x".to_owned(), true),
        ("at:space./x".to_owned(), true),
        ("at:spacecraft/x".to_owned(), false),
        ("at:space.example.thing".to_owned(), false),
        ("at:space-x".to_owned(), false),
        (format!("at://{OWNER_H}/space"), true),
        (format!("at://{DID}/app.bsky.feed.post/3k"), false),
        (format!("at://{DID}/{POST_PRIVATE}/3k"), false),
        (format!("at://{DID}/space.example.thing/3k"), false),
        (DID.to_owned(), false),
    ] {
        let got: bool = sqlx::query_scalar(&format!(
            "SELECT {UMBRAE_URI_SQL} FROM (SELECT $1::text AS uri) t"
        ))
        .bind(&uri)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(got, want, "{uri}");
        assert_eq!(is_umbrae_uri(&uri), want, "{uri}");
    }
}
