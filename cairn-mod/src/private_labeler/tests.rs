use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use sqlx::PgPool;
use umbrae_core::drisl::Value;
use umbrae_lexicons::LabelerRecord;

use super::check::{RecordError, check};
use super::lex::{LexError, to_drisl};
use super::records::{self, Collection, Image, Label, Profile, SELF_RKEY};
use super::{labels, subject};
use crate::model::label_values::LabelValues;
use crate::model::labeler::registry::Kind;
use crate::model::labels::identity::{LabelerKind, RouteError, kind_for_uri};
use crate::model::reasons::{Locale, Reason, ReasonGroup, ReasonList};

const ID: &str = "did:web:cairn.example:labeler:abcdefghijklmnopqrstuvwxyz";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const POST: &str = "at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3kabcdefghij2";
const CID: &str = "bafyreidefdycgbfy3oglcb6ism3eqhyp5llsrpzxjsuac2gsy4mtrtx244";

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn hidden_post() -> String {
    umbrae_core::uri::SpaceRef::new(AUTHOR, umbrae_lexicons::SPACE_TYPE, "3kgroupaaaaa2")
        .unwrap()
        .record(AUTHOR, umbrae_lexicons::POST, "3kpostaaaaaa2")
        .unwrap()
        .to_string()
}

fn locale(name: &str, description: Option<&str>) -> Vec<Locale> {
    vec![Locale {
        lang: "en".into(),
        name: name.into(),
        description: description.map(Into::into),
    }]
}

/// The policies and reasons records, from the default reason and label sets
/// and from a reason with no group and no description, each pass Umbrae's
/// rules: a builder that failed them would fail every creation.
#[test]
fn the_singletons_pass_from_the_default_sets() {
    let created = "2026-11-15T10:00:00.000000Z";
    let defaults = ReasonList::default_list();
    let labels = LabelValues::default_set();
    for kind in [Kind::Moderation, Kind::LabelsOnly] {
        let v = records::policies(kind, false, &defaults, &labels, created);
        match check(ID, Collection::Policies, SELF_RKEY, &v)
            .unwrap()
            .record
        {
            LabelerRecord::Policies(p) => {
                assert_eq!(p.label_values.len(), labels.values.len());
                assert!(p.label_key.is_none());
                let collections = p.subject_collections.unwrap();
                match kind {
                    Kind::Moderation => {
                        assert_eq!(p.reason_types.unwrap().len(), defaults.tokens().len());
                        assert_eq!(p.subject_types.unwrap(), ["account", "record"]);
                        assert!(collections.iter().any(|c| c == umbrae_lexicons::POST));
                        assert!(collections.iter().any(|c| c == "app.bsky.feed.post"));
                    }
                    Kind::LabelsOnly => {
                        assert!(p.reason_types.unwrap().is_empty());
                        assert!(p.subject_types.unwrap().is_empty());
                        assert!(collections.is_empty());
                    }
                }
            }
            other => panic!("{other:?}"),
        }
    }
    let v = records::reasons(&defaults, created);
    match check(ID, Collection::Reasons, SELF_RKEY, &v)
        .unwrap()
        .record
    {
        LabelerRecord::Reasons(r) => {
            assert_eq!(r.groups.len(), defaults.groups.len());
            assert_eq!(r.reasons.len(), defaults.tokens().len());
            assert!(r.reasons.iter().all(|x| x.group.is_some()));
        }
        other => panic!("{other:?}"),
    }
    // A reason whose group is not listed, with no description; a group with
    // none either, and a malformed token, left out.
    let odd = ReasonList {
        groups: vec![ReasonGroup {
            id: "listed".into(),
            locales: locale("Listed", None),
        }],
        reasons: vec![
            Reason {
                token: "tools.example.defs#reasonLoose".into(),
                group: "unlisted".into(),
                locales: locale("Loose", None),
            },
            Reason {
                token: "tools.example.defs#reasonListed".into(),
                group: "listed".into(),
                locales: locale("In a group", Some("Grouped")),
            },
            Reason {
                token: "not a token".into(),
                group: "listed".into(),
                locales: locale("Bad", None),
            },
        ],
    };
    let v = records::reasons(&odd, created);
    match check(ID, Collection::Reasons, SELF_RKEY, &v)
        .unwrap()
        .record
    {
        LabelerRecord::Reasons(r) => {
            assert_eq!(r.reasons.len(), 2);
            assert_eq!(r.reasons[0].group, None);
            assert_eq!(r.reasons[0].locales[0].description, "");
            assert_eq!(r.reasons[1].group.as_deref(), Some("listed"));
            assert_eq!(r.groups[0].locales[0].description, "");
        }
        other => panic!("{other:?}"),
    }
    let v = records::policies(Kind::Moderation, false, &odd, &labels, created);
    check(ID, Collection::Policies, SELF_RKEY, &v).unwrap();
}

/// The profile, an audience and labels pass, and their CIDs are stable.
#[test]
fn profile_audience_and_labels_pass() {
    let created = "2026-11-15T10:00:00.000000Z";
    let image_cid = umbrae_core::cid::Cid::for_raw(b"an image").to_string();
    let image = Image {
        cid: &image_cid,
        mime: "image/png",
        size: 1234,
    };
    let full = Profile {
        display_name: Some("Hidden"),
        description: Some("Members only"),
        avatar: Some(image),
        banner: Some(image),
    };
    for p in [full, Profile::default()] {
        let v = records::profile(&p, created);
        assert!(matches!(
            check(ID, Collection::Profile, SELF_RKEY, &v)
                .unwrap()
                .record,
            LabelerRecord::Profile(_)
        ));
    }
    let members: BTreeSet<String> = [AUTHOR.to_owned()].into();
    let aud_rkey = records::tid(at("2026-11-15T10:00:00Z"), 7);
    let v = records::audience(Some("Leads"), &members, created);
    assert!(matches!(
        check(ID, Collection::Audience, &aud_rkey, &v)
            .unwrap()
            .record,
        LabelerRecord::Audience(_)
    ));
    let cts = at("2026-11-15T10:00:00.123456Z");
    let hidden = hidden_post();
    for (uri, neg, audience) in [
        (POST, false, None),
        (AUTHOR, true, Some(aud_rkey.as_str())),
        (hidden.as_str(), false, None),
    ] {
        let l = Label {
            src: ID,
            uri,
            val: "spam",
            neg,
            cts,
            exp: Some(cts + Duration::days(1)),
            audience,
        };
        let v = records::label(&l);
        assert_eq!(v["cts"], "2026-11-15T10:00:00.123456Z");
        assert!(v.get("cid").is_none() && v.get("sig").is_none());
        let a = check(ID, Collection::Label, &records::tid(cts, 8), &v).unwrap();
        let b = check(ID, Collection::Label, &records::tid(cts, 8), &v).unwrap();
        assert_eq!(a.cid, b.cid);
        match a.record {
            LabelerRecord::Label(got) => {
                assert_eq!(got.uri, uri);
                assert_eq!(got.neg, neg);
                assert_eq!(got.audience.as_deref(), audience);
                assert!(got.cid.is_none());
            }
            other => panic!("{other:?}"),
        }
    }
}

/// The check refuses what Umbrae's rules refuse, before any write.
#[test]
fn a_bad_record_is_refused() {
    let cts = at("2026-11-15T10:00:00Z");
    let rkey = records::tid(cts, 1);
    let good = Label {
        src: ID,
        uri: POST,
        val: "spam",
        neg: false,
        cts,
        exp: None,
        audience: None,
    };
    let refused =
        |c: Collection, rkey: &str, v: &serde_json::Value| check(ID, c, rkey, v).unwrap_err();
    // Another labeler's src.
    let v = records::label(&Label {
        src: "did:web:cairn.example:labeler:zzzzzzzzzzzzzzzzzzzzzzzzzz",
        ..good
    });
    assert!(matches!(
        refused(Collection::Label, &rkey, &v),
        RecordError::Invalid(_)
    ));
    // A label at rkey self, a singleton at a TID.
    let v = records::label(&good);
    assert!(matches!(
        refused(Collection::Label, SELF_RKEY, &v),
        RecordError::Invalid(_)
    ));
    let v = records::profile(&Profile::default(), "2026-11-15T10:00:00Z");
    assert!(matches!(
        refused(Collection::Profile, &rkey, &v),
        RecordError::Invalid(_)
    ));
    // A subject inside an Umbrae that is not an Umbrae post.
    let like = hidden_post().replace(umbrae_lexicons::POST, umbrae_lexicons::LIKE);
    let v = records::label(&Label { uri: &like, ..good });
    assert!(matches!(
        refused(Collection::Label, &rkey, &v),
        RecordError::Invalid(_)
    ));
    // An audience that is not a TID.
    let v = records::label(&Label {
        audience: Some("leads"),
        ..good
    });
    assert!(matches!(
        refused(Collection::Label, &rkey, &v),
        RecordError::Invalid(_)
    ));
    // The value under another collection's key.
    let v = records::label(&good);
    assert!(matches!(
        refused(Collection::Audience, &rkey, &v),
        RecordError::Invalid(_)
    ));
    // A name past Umbrae's bounds (64 graphemes): refused with the rule,
    // never truncated, and the message carries no content.
    let long = "x".repeat(65);
    let list = ReasonList {
        groups: Vec::new(),
        reasons: vec![Reason {
            token: "tools.example.defs#reasonLong".into(),
            group: String::new(),
            locales: locale(&long, None),
        }],
    };
    let v = records::reasons(&list, "2026-11-15T10:00:00Z");
    let e = refused(Collection::Reasons, SELF_RKEY, &v);
    assert!(matches!(e, RecordError::Invalid(_)));
    assert!(!e.to_string().contains(&long), "{e}");
    // Not an Umbrae id.
    let v = records::label(&good);
    assert!(matches!(
        check("cairn.example", Collection::Label, &rkey, &v).unwrap_err(),
        RecordError::Key(_)
    ));
    // Not lexicon data.
    let mut v = records::label(&good);
    v["ver"] = json!(1.5);
    assert_eq!(
        refused(Collection::Label, &rkey, &v),
        RecordError::Lex(LexError::Number)
    );
    assert_eq!(
        refused(Collection::Label, &rkey, &json!([1])),
        RecordError::NotAnObject
    );
}

/// Lexicon JSON's `$bytes`, `$link` and blobs, and what it refuses.
#[test]
fn lexicon_json_to_the_data_model() {
    assert_eq!(
        to_drisl(&json!({"$bytes": "AQID"})).unwrap(),
        Value::Bytes(vec![1, 2, 3])
    );
    assert_eq!(
        to_drisl(&json!({"$bytes": "AQI="})).unwrap(),
        Value::Bytes(vec![1, 2])
    );
    let link = to_drisl(&json!({"$link": CID})).unwrap();
    assert!(matches!(&link, Value::Link(c) if c.to_string() == CID));
    let blob = to_drisl(&json!({
        "$type": "blob", "ref": {"$link": CID}, "mimeType": "image/png", "size": 3
    }))
    .unwrap();
    let m = blob.as_map().unwrap();
    assert_eq!(m["ref"], link);
    assert_eq!(m["size"], Value::Integer(3));
    assert_eq!(to_drisl(&json!(-7)).unwrap(), Value::Integer(-7));
    for (v, e) in [
        (json!(0.5), LexError::Number),
        (json!(u64::MAX), LexError::Number),
        (json!({"$bytes": "!!"}), LexError::Bytes),
        (json!({"$bytes": 1}), LexError::Bytes),
        (json!({"$link": "nope"}), LexError::Link),
        (json!({"$link": CID, "x": 1}), LexError::Mixed),
        (json!({"$bytes": "AQID", "x": 1}), LexError::Mixed),
    ] {
        assert_eq!(to_drisl(&v).unwrap_err(), e, "{v}");
    }
}

/// TIDs: valid, ordered by time, the clock id `seq mod 1024`.
#[test]
fn rkeys_are_tids() {
    let t = at("2026-11-15T10:00:00Z");
    let a = records::tid(t, 0);
    assert!(umbrae_core::uri::is_valid_tid(&a), "{a}");
    assert!(records::tid(t, 1) > a);
    assert!(records::tid(t + Duration::microseconds(1), 0) > records::tid(t, 1023));
    assert_eq!(records::tid(t, 1024), a);
    assert_eq!(records::tid(t, -1), records::tid(t, 1023));
    assert_eq!(
        Collection::parse(umbrae_lexicons::LABEL),
        Some(Collection::Label)
    );
    assert_eq!(Collection::parse("tools.umbrae.post"), None);
}

/// Routing with Umbrae's subject rule: an Umbrae post routes nowhere; the
/// kryphocron-post test still runs first, and public subjects stay public.
#[test]
fn hidden_posts_route_nowhere() {
    let hidden = hidden_post();
    assert!(subject::is_hidden_post(&hidden));
    assert_eq!(kind_for_uri(&hidden), Err(RouteError::OutOfScope));
    // Anything else inside an Umbrae: refused by cairn's own test.
    let like = hidden.replace(umbrae_lexicons::POST, umbrae_lexicons::LIKE);
    assert!(!subject::is_hidden_post(&like));
    assert_eq!(kind_for_uri(&like), Err(RouteError::OutOfScope));
    let private = format!("at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kabcdefghij2");
    assert!(!subject::is_hidden_post(&private));
    assert_eq!(kind_for_uri(&private), Ok(LabelerKind::Kryphocron));
    for uri in [POST, AUTHOR] {
        assert!(!subject::is_hidden_post(uri));
        assert_eq!(kind_for_uri(uri), Ok(LabelerKind::Public));
    }
}

async fn umbrae_labeler(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by, umbrae_id)
         VALUES ('hidden', 'Hidden', 'labels_only', 'draft', clock_timestamp(), 'operator', $1)
         RETURNING id",
    )
    .bind(ID)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn write_label(pool: &PgPool, labeler: i64, l: &Label<'_>) {
    let seq: i64 = sqlx::query_scalar("SELECT nextval('umbrae_record_seq')")
        .fetch_one(pool)
        .await
        .unwrap();
    let rkey = records::tid(l.cts, seq);
    let v = records::label(l);
    let cid = check(ID, Collection::Label, &rkey, &v).unwrap().cid;
    sqlx::query(
        "INSERT INTO umbrae_record (labeler_id, collection, rkey, value, cid, seq, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, clock_timestamp())",
    )
    .bind(labeler)
    .bind(Collection::Label.nsid())
    .bind(rkey)
    .bind(v)
    .bind(cid)
    .bind(seq)
    .execute(pool)
    .await
    .unwrap();
}

/// The current labels of a subject after an apply, a restricted re-apply and
/// a negation: each replaces the last for everyone (no `cid`, and the
/// audience is not part of the key), and other subjects are untouched.
#[crate::testing::cairn_test]
async fn current_labels_follow_the_latest_record(pool: PgPool) {
    let labeler = umbrae_labeler(&pool).await;
    let t = at("2026-11-15T10:00:00Z");
    let now_ms = (t + Duration::hours(1)).timestamp_millis();
    let audience = records::tid(t, 3);
    let base = Label {
        src: ID,
        uri: POST,
        val: "spam",
        neg: false,
        cts: t,
        exp: None,
        audience: None,
    };
    let current = |subject: Option<&'static str>| {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.unwrap();
            labels::stored(&mut conn, labeler, ID, subject)
                .await
                .unwrap()
        }
    };
    write_label(&pool, labeler, &base).await;
    write_label(
        &pool,
        labeler,
        &Label {
            uri: AUTHOR,
            ..base
        },
    )
    .await;
    let rows = current(Some(POST)).await;
    let now = labels::current(&rows, now_ms);
    assert_eq!(now.len(), 1);
    assert_eq!(now[0].audience, None);

    write_label(
        &pool,
        labeler,
        &Label {
            cts: t + Duration::microseconds(1),
            audience: Some(&audience),
            ..base
        },
    )
    .await;
    let rows = current(Some(POST)).await;
    let now = labels::current(&rows, now_ms);
    assert_eq!(now.len(), 1);
    assert_eq!(now[0].audience.as_deref(), Some(audience.as_str()));

    write_label(
        &pool,
        labeler,
        &Label {
            cts: t + Duration::microseconds(2),
            neg: true,
            ..base
        },
    )
    .await;
    let rows = current(Some(POST)).await;
    assert_eq!(rows.len(), 3);
    assert!(labels::current(&rows, now_ms).is_empty());
    // The account's label stands; every subject's records read at once.
    let all = current(None).await;
    assert_eq!(all.len(), 4);
    let now = labels::current(&all, now_ms);
    assert_eq!(now.len(), 1);
    assert_eq!(now[0].uri, AUTHOR);
    // A tombstone counts as never written.
    sqlx::query("UPDATE umbrae_record SET value = NULL, cid = NULL WHERE subject = $1")
        .bind(AUTHOR)
        .execute(&pool)
        .await
        .unwrap();
    assert!(labels::current(&current(None).await, now_ms).is_empty());
}

/// A record of `collection` by [`AUTHOR`] in the group of [`hidden_post`].
fn hidden_of(collection: &str, rkey: &str) -> String {
    hidden_in("3kgroupaaaaa2", collection, rkey)
}

fn hidden_in(skey: &str, collection: &str, rkey: &str) -> String {
    umbrae_core::uri::SpaceRef::new(AUTHOR, umbrae_lexicons::SPACE_TYPE, skey)
        .unwrap()
        .record(AUTHOR, collection, rkey)
        .unwrap()
        .to_string()
}

/// The fail-closed arms: of every Umbrae record kind, only a post and a
/// repost are subjects; every other kind (an earlier release and v0.4.2 lists,
/// exemptions, profiles, follows and gates, community feeds and list
/// subscriptions among them) is refused as a
/// subject, read as no label subject, and refused by Umbrae's reading of a
/// version. A label on a repost passes the record check and the Umbrae
/// refusals, read as Umbrae's repost subject.
#[test]
fn only_posts_and_reposts_are_hidden_subjects() {
    use crate::model::subject::{HiddenKind, ReadTier, Subject, SubjectError};
    for collection in [
        umbrae_lexicons::LIKE,
        umbrae_lexicons::GROUP,
        umbrae_lexicons::BOOKMARK,
        umbrae_lexicons::LIST,
        umbrae_lexicons::LISTITEM,
        umbrae_lexicons::EXEMPTION,
        umbrae_lexicons::PROFILE,
        umbrae_lexicons::FOLLOW,
        umbrae_lexicons::THREADGATE,
        umbrae_lexicons::POSTGATE,
        umbrae_lexicons::FEED,
        umbrae_lexicons::LIST_SUBSCRIPTION,
        // The kinds Umbrae added: known, and still no label subject.
        umbrae_lexicons::FEED_GENERATOR,
        umbrae_lexicons::STARTERPACK,
        umbrae_lexicons::LIST_OPT_OUT,
        umbrae_lexicons::BSKY_VERIFICATION,
        umbrae_lexicons::BSKY_STATUS,
        umbrae_lexicons::BSKY_BLOCK,
        "tools.umbrae.somethingNew",
    ] {
        let uri = hidden_of(collection, "3kpostaaaaaa3");
        assert_eq!(
            Subject::hidden(&uri),
            Err(SubjectError::UnknownCollection),
            "{collection}"
        );
        assert!(!subject::is_hidden_post(&uri), "{collection}");
        assert_eq!(kind_for_uri(&uri), Err(RouteError::OutOfScope));
        let value = json!({"$type": collection, "createdAt": "2026-11-15T10:00:00.000Z"});
        assert_eq!(super::hidden::classify(&uri, &value), None, "{collection}");
    }
    let post = Subject::hidden(&hidden_post()).unwrap();
    assert_eq!(post.hidden_uri().unwrap().kind(), Some(HiddenKind::Post));
    let repost_uri = hidden_of(umbrae_lexicons::REPOST, "3krepostaaaa2");
    let repost = Subject::hidden(&repost_uri).unwrap();
    let h = repost.hidden_uri().unwrap();
    assert_eq!(h.kind(), Some(HiddenKind::Repost));
    assert!(!h.is_post());
    assert_eq!(h.collection(), umbrae_lexicons::REPOST);
    assert_eq!(repost.did(), AUTHOR);
    assert_eq!(repost.read_tier(), ReadTier::Hidden);
    assert!(repost.enforceable().is_none());
    // Never a parent, a quote or a listing's item.
    assert!(crate::model::subject::HiddenUri::parse_post(&repost_uri).is_none());
    // Umbrae takes a label on it, as an Umbrae repost; it routes nowhere.
    assert!(!subject::is_hidden_post(&repost_uri));
    assert_eq!(subject::hidden_kind(&repost_uri), Some(HiddenKind::Repost));
    assert_eq!(subject::hidden_kind(&hidden_post()), Some(HiddenKind::Post));
    assert_eq!(kind_for_uri(&repost_uri), Err(RouteError::OutOfScope));
    let label = Label {
        src: ID,
        uri: &repost_uri,
        val: "spam",
        neg: false,
        cts: at("2026-11-15T10:00:00Z"),
        exp: None,
        audience: None,
    };
    let rkey = records::tid(label.cts, 1);
    let checked = check(ID, Collection::Label, &rkey, &records::label(&label)).unwrap();
    match checked.record {
        umbrae_lexicons::LabelerRecord::Label(l) => assert_eq!(
            umbrae_lexicons::label_subject(&l.uri),
            Some(umbrae_lexicons::LabelSubject::HiddenRepost(
                umbrae_core::uri::SpaceRecordUri::parse(&repost_uri).unwrap()
            ))
        ),
        other => panic!("not a label: {other:?}"),
    }
    // A label and a comment on it pass the Umbrae refusals.
    let mut ev = crate::model::events::Event::new(
        crate::model::events::EventType::Label,
        repost,
        "did:plc:umbraemoderatorzaaaaaaaa",
    );
    ev.create_label_vals = vec!["spam".to_owned()];
    assert!(super::refuse::event(&ev).is_ok());
    ev.kind = crate::model::events::EventType::Comment;
    ev.create_label_vals.clear();
    assert!(super::refuse::event(&ev).is_ok());
    let mut ev = crate::model::events::Event::new(
        crate::model::events::EventType::Label,
        post,
        "did:plc:umbraemoderatorzaaaaaaaa",
    );
    ev.create_label_vals = vec!["spam".to_owned()];
    assert!(super::refuse::event(&ev).is_ok());
}

/// Umbrae's reading of an Umbrae version: a post, with its quote of an
/// Umbrae post in its own Umbrae; a repost, with its post. A quote of an
/// Umbrae post in another Umbrae, a repost of one, a version whose type is
/// not its URI's collection, and a like are refused.
#[test]
fn hidden_versions_are_read_by_umbrae_rules() {
    use super::hidden::{HiddenRecord, HiddenRef, classify};
    let quoted = hidden_post();
    let quoting = hidden_of(umbrae_lexicons::POST, "3kpostaaaaaa3");
    let elsewhere = hidden_in("3kgroupbbbbb2", umbrae_lexicons::POST, "3kpostaaaaaa2");
    let at = "2026-11-15T10:00:00.000Z";
    let plain = json!({"$type": "tools.umbrae.post", "text": "hi", "createdAt": at});
    assert_eq!(
        classify(&quoting, &plain),
        Some(HiddenRecord::Post { quote: None })
    );
    let quote = |uri: &str| {
        json!({"$type": "tools.umbrae.post", "text": "look", "createdAt": at,
               "embed": {"$type": "app.bsky.embed.record", "record": {"uri": uri, "cid": CID}}})
    };
    let named = HiddenRef {
        uri: quoted.clone(),
        cid: CID.to_owned(),
    };
    assert_eq!(
        classify(&quoting, &quote(&quoted)),
        Some(HiddenRecord::Post {
            quote: Some(named.clone())
        })
    );
    // A quote of a public post names no Umbrae post.
    assert_eq!(
        classify(&quoting, &quote(POST)),
        Some(HiddenRecord::Post { quote: None })
    );
    assert_eq!(classify(&quoting, &quote(&elsewhere)), None);
    let repost_uri = hidden_of(umbrae_lexicons::REPOST, "3krepostaaaa2");
    let repost = |uri: &str| json!({"$type": "tools.umbrae.repost", "subject": {"uri": uri, "cid": CID}, "createdAt": at});
    assert_eq!(
        classify(&repost_uri, &repost(&quoted)),
        Some(HiddenRecord::Repost { subject: named })
    );
    assert_eq!(classify(&repost_uri, &repost(&elsewhere)), None);
    assert_eq!(classify(&quoting, &repost(&quoted)), None);
    let like_uri = hidden_of(umbrae_lexicons::LIKE, "3klikeaaaaaa2");
    let mut like = repost(&quoted);
    like["$type"] = json!(umbrae_lexicons::LIKE);
    assert_eq!(classify(&like_uri, &like), None);
}

/// An Umbrae post's self-labels (Umbrae) are read as on a public
/// post: a post carrying them is still a post, its text on the Post card;
/// malformed ones refuse the version, as Umbrae's rules do.
#[test]
fn a_hidden_post_with_self_labels_is_read() {
    use super::hidden::{HiddenRead, HiddenRecord, classify, read};
    let uri = hidden_of(umbrae_lexicons::POST, "3kpostaaaaaa3");
    let at = "2026-11-15T10:00:00.000Z";
    let labelled = json!({"$type": "tools.umbrae.post", "text": "hi", "createdAt": at,
        "labels": {"$type": "com.atproto.label.defs#selfLabels", "values": [{"val": "nudity"}]}});
    assert_eq!(
        classify(&uri, &labelled),
        Some(HiddenRecord::Post { quote: None })
    );
    assert!(matches!(read(&uri, &labelled), HiddenRead::Post(p) if p.text == "hi"));
    let eleven: Vec<_> = (0..11).map(|i| json!({"val": format!("v{i}")})).collect();
    let too_many = json!({"$type": "tools.umbrae.post", "text": "hi", "createdAt": at,
        "labels": {"$type": "com.atproto.label.defs#selfLabels", "values": eleven}});
    assert_eq!(classify(&uri, &too_many), None);
}

/// `can_view_label` reads every existing kind as an earlier release: a label on
/// an account or a public record shows to anyone the labeler is shown to;
/// one on an Umbrae post only to those who may see the post (never without
/// its Umbrae's state); one on anything else, an Umbrae repost included, to
/// nobody.
#[test]
fn can_view_label_is_unchanged_for_the_existing_kinds() {
    use umbrae::access::{SpaceState, Tri, ViewContext};
    struct Known;
    impl ViewContext for Known {
        fn is_active(&self, _did: &str) -> Tri {
            Tri::Yes
        }
        fn blocked(&self, _a: &str, _b: &str) -> Tri {
            Tri::No
        }
    }
    const MEMBER: &str = "did:plc:memberzaaaaaaaaaaaaaaaaa";
    const STRANGER: &str = "did:plc:strangerzaaaaaaaaaaaaaaa";
    let space = umbrae::space::group_space(AUTHOR, "3kgroupaaaaa2").unwrap();
    let mut state = SpaceState::new(space, Some(umbrae::space::group_policy(None)));
    state.members.insert(
        MEMBER,
        umbrae_core::policy::MemberAccess {
            read: true,
            write: false,
        },
    );
    let label = |uri: &str| umbrae_lexicons::Label {
        ver: Some(1),
        src: ID.to_owned(),
        uri: uri.to_owned(),
        cid: None,
        val: "spam".to_owned(),
        neg: false,
        cts: "2026-11-15T10:00:00.000Z".to_owned(),
        exp: None,
        sig: None,
        audience: None,
    };
    let audiences = umbrae::labeler::Audiences::default();
    let sees = |viewer: Option<&str>, uri: &str, state: Option<&SpaceState>| {
        umbrae::labeler::can_view_label(viewer, &label(uri), state, &audiences, &Known)
    };
    let account_uri = format!("at://{AUTHOR}");
    for uri in [AUTHOR, account_uri.as_str(), POST] {
        for viewer in [Some(MEMBER), Some(STRANGER), None] {
            assert!(sees(viewer, uri, None), "{uri}");
            assert!(sees(viewer, uri, Some(&state)), "{uri}");
        }
    }
    let hidden = hidden_post();
    assert!(sees(Some(MEMBER), &hidden, Some(&state)));
    assert!(sees(Some(AUTHOR), &hidden, Some(&state)));
    assert!(!sees(Some(STRANGER), &hidden, Some(&state)));
    assert!(!sees(None, &hidden, Some(&state)));
    assert!(!sees(Some(MEMBER), &hidden, None));
    let repost = hidden_of(umbrae_lexicons::REPOST, "3krepostaaaa2");
    assert!(!sees(Some(MEMBER), &repost, Some(&state)));
    assert!(!sees(Some(AUTHOR), &repost, Some(&state)));
}

/// A label on an Umbrae repost, read as its server must read it: the
/// reposted post is the one a held version of the repost names (Umbrae's
/// reading, [`super::hidden::classify`]), and `can_view_repost_label` shows
/// the label only to people who may see the repost and that post, in the
/// repost's own Umbrae. Without the post, `can_view_label` shows it to
/// nobody, so a repost with no held version shows its label to nobody.
#[test]
fn repost_labels_follow_the_repost_and_its_post() {
    use super::hidden::{HiddenRecord, classify};
    use umbrae::access::{SpaceState, Tri, ViewContext};
    use umbrae::labeler::{Audiences, can_view_label, can_view_repost_label};
    use umbrae_core::uri::SpaceRecordUri;
    /// Everyone active; each pair blocks each other.
    struct Blocks(&'static [(&'static str, &'static str)]);
    impl ViewContext for Blocks {
        fn is_active(&self, _did: &str) -> Tri {
            Tri::Yes
        }
        fn blocked(&self, a: &str, b: &str) -> Tri {
            if self
                .0
                .iter()
                .any(|&(x, y)| (x == a && y == b) || (x == b && y == a))
            {
                Tri::Yes
            } else {
                Tri::No
            }
        }
    }
    const POSTER: &str = "did:plc:posterzaaaaaaaaaaaaaaaaa";
    const REPOSTER: &str = "did:plc:reposterzaaaaaaaaaaaaaaa";
    const MEMBER: &str = "did:plc:memberzaaaaaaaaaaaaaaaaa";
    const STRANGER: &str = "did:plc:strangerzaaaaaaaaaaaaaaa";
    let rw = umbrae_core::policy::MemberAccess {
        read: true,
        write: true,
    };
    let space = umbrae::space::group_space(AUTHOR, "3kgroupaaaaa2").unwrap();
    let mut state = SpaceState::new(space.clone(), Some(umbrae::space::group_policy(None)));
    for m in [POSTER, REPOSTER, MEMBER] {
        state.members.insert(m, rw);
    }
    let post = space
        .record(POSTER, umbrae_lexicons::POST, "3kpostaaaaaa2")
        .unwrap();
    let repost = space
        .record(REPOSTER, umbrae_lexicons::REPOST, "3krepostaaaa2")
        .unwrap();
    // The reposted post, as the held version names it.
    let version = json!({"$type": "tools.umbrae.repost",
        "subject": {"uri": post.to_string(), "cid": CID},
        "createdAt": "2026-11-15T10:00:00.000Z"});
    let Some(HiddenRecord::Repost { subject }) = classify(&repost.to_string(), &version) else {
        panic!("not read as a repost");
    };
    let reposted = SpaceRecordUri::parse(&subject.uri).unwrap();
    assert_eq!(reposted, post);
    let label = umbrae_lexicons::Label {
        ver: Some(1),
        src: ID.to_owned(),
        uri: repost.to_string(),
        cid: None,
        val: "spam".to_owned(),
        neg: false,
        cts: "2026-11-15T10:00:00.000Z".to_owned(),
        exp: None,
        sig: None,
        audience: None,
    };
    let audiences = Audiences::default();
    let open = Blocks(&[]);
    let sees = |viewer: Option<&str>, s: Option<&SpaceState>, ctx: &Blocks| {
        // Outside communities the repost and its post share one Umbrae.
        can_view_repost_label(viewer, &label, &reposted, s, s, &audiences, ctx)
    };
    assert!(sees(Some(MEMBER), Some(&state), &open));
    assert!(!sees(Some(STRANGER), Some(&state), &open));
    assert!(!sees(None, Some(&state), &open));
    // Blocked from the post's author, or from the reposter: hidden.
    assert!(!sees(
        Some(MEMBER),
        Some(&state),
        &Blocks(&[(MEMBER, POSTER)])
    ));
    assert!(!sees(
        Some(MEMBER),
        Some(&state),
        &Blocks(&[(MEMBER, REPOSTER)])
    ));
    // Without the repost's Umbrae state: nobody.
    assert!(!sees(Some(MEMBER), None, &open));
    // Without the reposted post, the label shows to nobody.
    assert!(!can_view_label(
        Some(MEMBER),
        &label,
        Some(&state),
        &audiences,
        &open
    ));
}

/// The community used by the community tests: prism's app, key `art`.
const APP: &str = "did:web:prism.example#umbrae_app";
/// Another app, for lookalikes.
const OTHER_APP: &str = "did:web:other.example#umbrae_app";

fn art() -> umbrae_lexicons::CommunityRef {
    umbrae_lexicons::CommunityRef::new(APP, "art").unwrap()
}

/// `author`'s own Umbrae for `community`: where a member keeps every record
/// they write for it.
fn community_record(
    community: &umbrae_lexicons::CommunityRef,
    author: &str,
    collection: &str,
    rkey: &str,
) -> String {
    umbrae::space::community_space(author, community)
        .unwrap()
        .record(author, collection, rkey)
        .unwrap()
        .to_string()
}

/// In a community each member writes in their own Umbrae: a repost, or a
/// quote, in Bob's names Alice's post in hers, and Umbrae's reading takes
/// it. One naming a post in another community's Umbrae is refused. A post
/// sent to a community feed is still a post; the feed itself, and a list
/// subscription, are no subjects and no moderable records (fail closed).
#[test]
fn community_records_are_read_by_umbrae_rules() {
    use super::hidden::{HiddenRead, HiddenRecord, HiddenRef, classify, read};
    use crate::model::subject::{ReadTier, Subject, SubjectError, read_tier};
    const BOB: &str = "did:plc:bobzaaaaaaaaaaaaaaaaaaaa";
    let at = "2026-11-27T10:00:00.000Z";
    let alices = community_record(&art(), AUTHOR, umbrae_lexicons::POST, "3kpostaaaaaa2");
    let repost = community_record(&art(), BOB, umbrae_lexicons::REPOST, "3krepostaaaa2");
    let quoting = community_record(&art(), BOB, umbrae_lexicons::POST, "3kpostaaaaaa3");
    let sref = |uri: &str| json!({"uri": uri, "cid": CID});
    let reposting =
        |uri: &str| json!({"$type": "tools.umbrae.repost", "subject": sref(uri), "createdAt": at});
    let quote = |uri: &str| {
        json!({"$type": "tools.umbrae.post", "text": "look", "createdAt": at,
               "embed": {"$type": "app.bsky.embed.record", "record": sref(uri)}})
    };
    let named = HiddenRef {
        uri: alices.clone(),
        cid: CID.to_owned(),
    };
    assert_eq!(
        classify(&repost, &reposting(&alices)),
        Some(HiddenRecord::Repost {
            subject: named.clone()
        })
    );
    assert_eq!(
        classify(&quoting, &quote(&alices)),
        Some(HiddenRecord::Post { quote: Some(named) })
    );
    // Another community's Umbrae (another key, or another app) is not this
    // one.
    let music = umbrae_lexicons::CommunityRef::new(APP, "music").unwrap();
    let elsewhere = community_record(&music, AUTHOR, umbrae_lexicons::POST, "3kpostaaaaaa2");
    let other = umbrae_lexicons::CommunityRef::new(OTHER_APP, "art").unwrap();
    let lookalike = community_record(&other, AUTHOR, umbrae_lexicons::POST, "3kpostaaaaaa2");
    for far in [&elsewhere, &lookalike] {
        assert_eq!(classify(&repost, &reposting(far)), None, "{far}");
        assert_eq!(classify(&quoting, &quote(far)), None, "{far}");
    }
    // A post sent to a feed in its community is read as a post.
    let feed = community_record(&art(), AUTHOR, umbrae_lexicons::FEED, "3kfeedaaaaaa2");
    let sent = json!({"$type": "tools.umbrae.post", "text": "to the feed", "createdAt": at,
                      "feeds": [sref(&feed)]});
    let post = community_record(&art(), BOB, umbrae_lexicons::POST, "3kpostaaaaaa4");
    assert_eq!(
        classify(&post, &sent),
        Some(HiddenRecord::Post { quote: None })
    );
    assert!(matches!(read(&post, &sent), HiddenRead::Post(p) if p.text == "to the feed"));
    assert!(Subject::hidden(&post).is_ok());
    // The feed and a list subscription: hidden, never public, never a
    // subject, never moderable.
    let feed_value = json!({"$type": "tools.umbrae.feed", "name": "Art",
                            "authors": [AUTHOR], "createdAt": at});
    let list = community_record(&art(), AUTHOR, umbrae_lexicons::LIST, "3klistaaaaaa2");
    let subscription = umbrae::space::only_me_space(BOB)
        .unwrap()
        .record(BOB, umbrae_lexicons::LIST_SUBSCRIPTION, "3ksubaaaaaaa2")
        .unwrap()
        .to_string();
    let sub_value =
        json!({"$type": "tools.umbrae.listSubscription", "list": sref(&list), "createdAt": at});
    for (uri, value) in [(&feed, &feed_value), (&subscription, &sub_value)] {
        assert_eq!(read_tier(uri), ReadTier::Hidden, "{uri}");
        assert_eq!(
            Subject::hidden(uri),
            Err(SubjectError::UnknownCollection),
            "{uri}"
        );
        assert_eq!(subject::hidden_kind(uri), None, "{uri}");
        assert_eq!(kind_for_uri(uri), Err(RouteError::OutOfScope), "{uri}");
        assert_eq!(classify(uri, value), None, "{uri}");
        assert_eq!(read(uri, value), HiddenRead::Refused, "{uri}");
    }
}

/// A label on a community repost, read as the app must read it: the repost
/// is in the reposter's Umbrae and its post in the poster's, so
/// `can_view_repost_label` takes both states. A member of the community
/// sees it; an outsider doesn't; with the post's state taken from a
/// lookalike naming another app, or with the repost's state passed for
/// both, nobody does.
#[test]
fn community_repost_labels_take_both_umbrae() {
    use super::hidden::{HiddenRecord, classify};
    use umbrae::access::{SpaceState, Tri, ViewContext};
    use umbrae::labeler::{Audiences, can_view_repost_label};
    use umbrae_core::uri::SpaceRecordUri;
    struct Open;
    impl ViewContext for Open {
        fn is_active(&self, _did: &str) -> Tri {
            Tri::Yes
        }
        fn blocked(&self, _a: &str, _b: &str) -> Tri {
            Tri::No
        }
    }
    const BOB: &str = "did:plc:bobzaaaaaaaaaaaaaaaaaaaa";
    const MEMBER: &str = "did:plc:memberzaaaaaaaaaaaaaaaaa";
    const STRANGER: &str = "did:plc:strangerzaaaaaaaaaaaaaaa";
    let state_of = |author: &str, app: &str| {
        let mut s = SpaceState::new(
            umbrae::space::community_space(author, &art()).unwrap(),
            Some(umbrae::space::managed_policy(app)),
        );
        s.community = Some(art());
        let rw = umbrae_core::policy::MemberAccess {
            read: true,
            write: true,
        };
        for m in [AUTHOR, BOB] {
            s.members.insert(m, rw);
        }
        s.members.insert(
            MEMBER,
            umbrae_core::policy::MemberAccess {
                read: true,
                write: false,
            },
        );
        s
    };
    let post = community_record(&art(), AUTHOR, umbrae_lexicons::POST, "3kpostaaaaaa2");
    let repost = community_record(&art(), BOB, umbrae_lexicons::REPOST, "3krepostaaaa2");
    let version = json!({"$type": "tools.umbrae.repost",
        "subject": {"uri": post, "cid": CID}, "createdAt": "2026-11-27T10:00:00.000Z"});
    let Some(HiddenRecord::Repost { subject }) = classify(&repost, &version) else {
        panic!("not read as a repost");
    };
    let reposted = SpaceRecordUri::parse(&subject.uri).unwrap();
    let label = umbrae_lexicons::Label {
        ver: Some(1),
        src: ID.to_owned(),
        uri: repost.clone(),
        cid: None,
        val: "spam".to_owned(),
        neg: false,
        cts: "2026-11-27T10:00:00.000Z".to_owned(),
        exp: None,
        sig: None,
        audience: None,
    };
    let (posters, reposters) = (state_of(AUTHOR, APP), state_of(BOB, APP));
    let lookalike = state_of(AUTHOR, OTHER_APP);
    let audiences = Audiences::default();
    let sees = |v: &str, r: &SpaceState, s: &SpaceState| {
        can_view_repost_label(
            Some(v),
            &label,
            &reposted,
            Some(r),
            Some(s),
            &audiences,
            &Open,
        )
    };
    assert!(sees(MEMBER, &reposters, &posters));
    assert!(!sees(STRANGER, &reposters, &posters));
    assert!(!sees(MEMBER, &reposters, &lookalike));
    assert!(!sees(MEMBER, &reposters, &reposters));
}

/// Umbrae profiles are not subjects. Under Umbrae an account has one
/// Umbrae profile, in its profile Umbrae; the per-audience copies of 0.7
/// (in its followers, group and everyone Umbrae) are legacy. Each is a URI
/// of its own: hidden (never read or routed as public), refused as a
/// subject, and taking no label (Umbrae's `label_subject` refuses a
/// profile), so no copy's label can reach another, and no two are ever
/// taken for one.
#[test]
fn profiles_and_their_copies_are_never_subjects() {
    use crate::model::subject::{HiddenUri, ReadTier, Subject, SubjectError, read_tier};
    let in_space = |space: umbrae_core::uri::SpaceRef| {
        space
            .record(AUTHOR, umbrae_lexicons::PROFILE, umbrae_lexicons::SELF_RKEY)
            .unwrap()
            .to_string()
    };
    let copies = [
        in_space(umbrae::space::profile_space(AUTHOR).unwrap()),
        in_space(umbrae::space::followers_space(AUTHOR).unwrap()),
        in_space(umbrae::space::group_space(AUTHOR, "3kgroupaaaaa2").unwrap()),
        in_space(umbrae::space::everyone_space(AUTHOR).unwrap()),
    ];
    let distinct: BTreeSet<&String> = copies.iter().collect();
    assert_eq!(distinct.len(), copies.len());
    for uri in &copies {
        assert_eq!(read_tier(uri), ReadTier::Hidden, "{uri}");
        assert_eq!(
            Subject::hidden(uri),
            Err(SubjectError::UnknownCollection),
            "{uri}"
        );
        assert!(HiddenUri::parse(uri).is_none(), "{uri}");
        assert_eq!(umbrae_lexicons::label_subject(uri), None, "{uri}");
        assert_eq!(subject::hidden_kind(uri), None, "{uri}");
        assert_eq!(kind_for_uri(uri), Err(RouteError::OutOfScope), "{uri}");
    }
}

/// A community labeler's policy: the one cairn makes passes; one that is
/// unpublished, names another app, is a memberspace policy, or isn't a
/// policy at all fails, and so does a community Umbrae's rules refuse.
#[test]
fn community_labeler_policies_are_checked() {
    use super::community::{Community, PolicyRefused, check, community_ref, policy_for};
    let c = Community {
        app: APP.to_owned(),
        key: "art".to_owned(),
    };
    let good = policy_for(APP);
    assert_eq!(good["$type"], "com.atproto.managedspace.policy");
    assert_eq!(good["managingApp"], APP);
    assert_eq!(good["publishPolicy"], true);
    assert_eq!(check(ID, &c, &good), Ok(()));
    let mut unpublished = good.clone();
    unpublished["publishPolicy"] = json!(false);
    assert!(matches!(
        check(ID, &c, &unpublished),
        Err(PolicyRefused::Misconfigured(_))
    ));
    assert_eq!(
        check(ID, &c, &policy_for(OTHER_APP)),
        Err(PolicyRefused::WrongApp)
    );
    let member = json!({"$type": "com.atproto.memberspace.policy", "publicRead": false,
        "publicWrite": false, "allowedApps": ["https://prism.example/client.json"],
        "publishPolicy": true, "publishMembers": false});
    assert_eq!(check(ID, &c, &member), Err(PolicyRefused::WrongApp));
    for bad in [
        json!({"$type": "com.example.policy"}),
        json!({"managingApp": APP}),
        json!("not an object"),
    ] {
        assert!(
            matches!(check(ID, &c, &bad), Err(PolicyRefused::Unreadable(_))),
            "{bad}"
        );
    }
    for (app, key) in [
        ("did:web:prism.example", "art"),
        ("https://prism.example#umbrae_app", "art"),
        (APP, "Art"),
        (APP, ""),
    ] {
        assert!(community_ref(app, key).is_err(), "{app} {key}");
        let c = Community {
            app: app.to_owned(),
            key: key.to_owned(),
        };
        assert!(matches!(
            check(ID, &c, &good),
            Err(PolicyRefused::Community(_))
        ));
    }
}
