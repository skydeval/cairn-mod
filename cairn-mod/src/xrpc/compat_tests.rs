//! The compat reads and the author inbox: redaction on every
//! endpoint, read endpoints admit nothing, the filters, and the
//! one-clock rule on a skewed host.

use base64::Engine;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::tests::{Env, env};
use super::*;
use crate::auth::service::tests::Issuer;
use crate::model::cid::RecordCid;
use crate::model::record::{encode_block, value_from_json};
use crate::testing::skew;
use crate::testing::{EventFixture, Reply, TestSubject, VersionFixture};

pub(crate) const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const PLAINTEXT: &str = "PLAINTEXT-MARKER-7f3a";
const PAYLOAD: &[u8] = b"\x01ENCODED-PAYLOAD-MARKER-91c2 with more bytes";
const NOTE: &str = "MODERATOR-NOTE-MARKER-55d0";

fn block(json: &Value) -> (Vec<u8>, String) {
    let b = encode_block(&value_from_json(json).unwrap()).unwrap();
    let cid = RecordCid::of_block(&b).canonical();
    (b, cid)
}

/// Store a version of `s` and return its CID.
async fn version(pool: &PgPool, s: &TestSubject, value: &Value) -> String {
    let (b, cid) = block(value);
    VersionFixture::new(s, &cid)
        .value(b)
        .from_pds()
        .insert(pool)
        .await;
    cid
}

/// A status row for `s`.
async fn add_status(pool: &PgPool, s: &TestSubject, cid: Option<&str>) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO moderation_subject_status
             (did, record_path, record_cid, review_state, last_reported_at, created_at, updated_at)
         VALUES ($1, $2, $3, 'open', clock_timestamp(), clock_timestamp(), clock_timestamp())
         RETURNING id",
    )
    .bind(&s.did)
    .bind(&s.record_path)
    .bind(cid)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn set(pool: &PgPool, sql: &str, id: i64) {
    sqlx::query(sql).bind(id).execute(pool).await.unwrap();
}

async fn identity(pool: &PgPool, did: &str, handle: &str) {
    sqlx::query(
        "INSERT INTO stored_did_document (did, document, handle, resolved_at)
         VALUES ($1, $2, $3, clock_timestamp())",
    )
    .bind(did)
    .bind(json!({"id": did}))
    .bind(handle)
    .execute(pool)
    .await
    .unwrap();
}

fn text_post() -> Value {
    json!({
        "$type": "tools.kryphocron.feed.postPrivate",
        "text": PLAINTEXT,
        "facets": [{"index": {"byteStart": 0, "byteEnd": 4}, "features": []}],
        "createdAt": "2026-11-01T00:00:00.000Z"
    })
}

fn encoded_post() -> Value {
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(PAYLOAD);
    json!({
        "$type": "tools.kryphocron.feed.postPrivate",
        "encodedContent": {"$bytes": b64},
        "encodedContentCodec": "laquna/0.2",
        "createdAt": "2026-11-01T00:00:00.000Z"
    })
}

/// Every form the secret bytes could take in a JSON answer.
pub(crate) fn needles() -> Vec<String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let mut n = vec![PLAINTEXT.to_owned(), "ENCODED-PAYLOAD-MARKER".to_owned()];
    for bytes in [PAYLOAD, PLAINTEXT.as_bytes()] {
        for e in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
            n.push(e.encode(bytes));
        }
    }
    n
}

async fn raw(e: &Env, nsid: &str, query: &str, who: &Issuer) -> (u16, String) {
    let resp = reqwest::Client::new()
        .get(e.url(&format!("/xrpc/{nsid}?{query}")))
        .bearer_auth(who.token(|_, c| c.lxm = nsid.into()))
        .send()
        .await
        .unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// A fingerprint of every table's content: equal before and after means
/// nothing was written.
pub(crate) async fn fingerprint(pool: &PgPool) -> Vec<(String, Option<String>)> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
         WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = Vec::new();
    for t in tables {
        let h: Option<String> = sqlx::query_scalar(&format!(
            "SELECT md5(string_agg(x::text, ',' ORDER BY x::text)) FROM \"{t}\" x"
        ))
        .fetch_one(pool)
        .await
        .unwrap();
        out.push((t, h));
    }
    out
}

pub(crate) struct Seeded {
    pub(crate) text: TestSubject,
    pub(crate) encoded: TestSubject,
    pub(crate) public: TestSubject,
    pub(crate) events: Vec<i64>,
}

/// Two kryphocron posts (text form and encoded) and a public one, each
/// reported; the encoded one taken down with a moderator note.
pub(crate) async fn seed(pool: &PgPool) -> Seeded {
    identity(pool, AUTHOR, "author.example").await;
    let text = TestSubject::kryphocron_post(AUTHOR, "t1");
    let encoded = TestSubject::kryphocron_post(AUTHOR, "e1");
    let public = TestSubject::public_post(AUTHOR, "p1");
    let mut events = Vec::new();
    for (s, v) in [
        (&text, text_post()),
        (&encoded, encoded_post()),
        (
            &public,
            json!({"$type": "app.bsky.feed.post", "text": "PUBLIC-TEXT-OK", "createdAt": "2026-11-01T00:00:00.000Z"}),
        ),
    ] {
        let cid = version(pool, s, &v).await;
        add_status(pool, s, Some(&cid)).await;
        events.push(
            EventFixture::new("modEventReport", s)
                .cid(&cid)
                .by("did:plc:reporterzaaaaaaaaaaaaaaa")
                .report_type("com.atproto.moderation.defs#reasonSpam")
                .insert(pool)
                .await,
        );
    }
    let cid: String = sqlx::query_scalar("SELECT cid FROM subject_snapshot WHERE uri = $1")
        .bind(encoded.uri())
        .fetch_one(pool)
        .await
        .unwrap();
    events.push(
        EventFixture::new("modEventTakedown", &encoded)
            .cid(&cid)
            .comment(NOTE)
            .insert(pool)
            .await,
    );
    sqlx::query("UPDATE moderation_subject_status SET takendown = true WHERE record_path = $1")
        .bind(&encoded.record_path)
        .execute(pool)
        .await
        .unwrap();
    Seeded {
        text,
        encoded,
        public,
        events,
    }
}

#[crate::testing::cairn_test]
async fn no_compat_answer_carries_kryphocron_content(pool: PgPool) {
    let e = env(&pool).await;
    let s = seed(&pool).await;
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    // A second member, so that the openings log is on.
    e.member(
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        crate::auth::roles::Role::Moderator,
    )
    .await;
    let author = e.issuer(AUTHOR);
    let kryphocron_uris = [s.text.uri().unwrap(), s.encoded.uri().unwrap()];
    let mut calls: Vec<(&str, String)> = Vec::new();
    for uri in &kryphocron_uris {
        calls.push((moderation::GET_RECORD, format!("uri={}", enc(uri))));
        calls.push((moderation::QUERY_STATUSES, format!("subject={}", enc(uri))));
        calls.push((moderation::QUERY_EVENTS, format!("subject={}", enc(uri))));
    }
    calls.push((
        moderation::GET_RECORDS,
        kryphocron_uris
            .iter()
            .map(|u| format!("uris={}", enc(u)))
            .collect::<Vec<_>>()
            .join("&"),
    ));
    calls.push((moderation::QUERY_STATUSES, "includeMuted=true".into()));
    calls.push((moderation::QUERY_EVENTS, String::new()));
    for id in &s.events {
        calls.push((moderation::GET_EVENT, format!("id={id}")));
    }
    let needles = needles();
    for (nsid, q) in &calls {
        let (status, body) = raw(&e, nsid, q, &t).await;
        assert_eq!(status, 200, "{nsid}?{q}: {body}");
        for n in &needles {
            assert!(!body.contains(n.as_str()), "{nsid}?{q} carries {n}: {body}");
        }
    }
    // The author's inbox carries neither the content nor the moderator's note.
    for (nsid, q) in [
        (inbox::LIST_ACTIONED_SUBJECTS, String::new()),
        (
            inbox::GET_ACTIONED_SUBJECT,
            format!("subject={}", enc(&kryphocron_uris[1])),
        ),
    ] {
        let (status, body) = raw(&e, nsid, &q, &author).await;
        assert_eq!(status, 200, "{nsid}: {body}");
        for n in needles.iter().map(String::as_str).chain([NOTE]) {
            assert!(!body.contains(n), "{nsid} carries {n}: {body}");
        }
        assert!(!body.contains("\"record\""), "no record field: {body}");
    }
    // The redaction marker stands in; clear fields stay.
    let (_, v) = e
        .get(
            moderation::GET_RECORD,
            &format!("uri={}", enc(&kryphocron_uris[1])),
            Some(&t),
        )
        .await;
    assert_eq!(
        v["value"]["cairnRedacted"],
        json!({"$type": "tools.cairn.moderation.defs#redacted", "fields": ["encodedContent"]})
    );
    assert_eq!(v["value"]["encodedContentCodec"], "laquna/0.2");
    assert_eq!(v["blobs"], json!([]));
    let (_, v) = e
        .get(
            moderation::GET_RECORD,
            &format!("uri={}", enc(&kryphocron_uris[0])),
            Some(&t),
        )
        .await;
    assert_eq!(
        v["value"]["cairnRedacted"]["fields"],
        json!(["text", "facets"])
    );
    // Positive control: the grep sees a public post's text.
    let (_, body) = raw(
        &e,
        moderation::GET_RECORD,
        &format!("uri={}", enc(&s.public.uri().unwrap())),
        &t,
    )
    .await;
    assert!(body.contains("PUBLIC-TEXT-OK"), "{body}");
    // The moderator sees the note on the moderator endpoint.
    let (_, body) = raw(
        &e,
        moderation::GET_EVENT,
        &format!("id={}", s.events[3]),
        &t,
    )
    .await;
    assert!(body.contains(NOTE));
    // With no content in an answer, none is an opening.
    let openings: i64 = sqlx::query_scalar("SELECT count(*) FROM post_opening")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(openings, 0);
}

/// Blank the ids and times in `v`, at every depth.
fn unstamp(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "id" || k.ends_with("At") {
                    *x = Value::Null;
                } else {
                    unstamp(x);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(unstamp),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// A kryphocron post nobody reported answers as one cairn does not hold: the
/// same words for one held and one not, on every method that shows a
/// record, an event or a case, after a takedown and its reversal too. A
/// report opens it.
#[crate::testing::cairn_test]
async fn a_closed_post_answers_as_one_not_held(pool: PgPool) {
    let e = env(&pool).await;
    seed(&pool).await;
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    let held = TestSubject::kryphocron_post(AUTHOR, "zzheld");
    let absent = TestSubject::kryphocron_post(AUTHOR, "zznone");
    version(&pool, &held, &text_post()).await;
    let mut answers = Vec::new();
    for s in [&held, &absent] {
        let uri = s.uri().unwrap();
        // The same history: cairn acted on both.
        let ev = EventFixture::new("modEventAcknowledge", s)
            .insert(&pool)
            .await;
        // A takedown lists the media of what cairn holds, on both the event
        // and the case.
        let cids: &[&str] = if s.record_path == held.record_path {
            &["bafkheldblob"]
        } else {
            &[]
        };
        let mut down = 0;
        for action in ["modEventTakedown", "modEventReverseTakedown"] {
            let id = EventFixture::new(action, s).insert(&pool).await;
            sqlx::query("UPDATE moderation_event SET subject_blob_cids = $2 WHERE id = $1")
                .bind(id)
                .bind(cids)
                .execute(&pool)
                .await
                .unwrap();
            if down == 0 {
                down = id;
            }
        }
        add_status(&pool, s, None).await;
        sqlx::query("UPDATE moderation_subject_status SET blob_cids = $2 WHERE record_path = $1")
            .bind(&s.record_path)
            .bind(cids)
            .execute(&pool)
            .await
            .unwrap();
        let mut all = String::new();
        for (nsid, q) in [
            (moderation::GET_RECORD, format!("uri={}", enc(&uri))),
            (moderation::GET_RECORDS, format!("uris={}", enc(&uri))),
            (
                crate::xrpc::get_subjects::GET_SUBJECTS,
                format!("subjects={}", enc(&uri)),
            ),
            (moderation::GET_EVENT, format!("id={ev}")),
            (moderation::GET_EVENT, format!("id={down}")),
            (moderation::QUERY_EVENTS, format!("subject={}", enc(&uri))),
            (moderation::QUERY_STATUSES, format!("subject={}", enc(&uri))),
        ] {
            let (status, mut v) = e.get(nsid, &q, Some(&t)).await;
            assert!(!v.to_string().contains("bafkheldblob"), "{nsid}: {v}");
            unstamp(&mut v);
            all.push_str(&format!("{nsid} {status} {v}\n"));
        }
        assert!(
            all.contains("RecordNotFound") && all.contains("recordViewNotFound"),
            "{all}"
        );
        assert!(!all.contains("cairnRedacted"), "{all}");
        answers.push(all.replace(&s.record_path, "PATH"));
    }
    assert_eq!(answers[0], answers[1]);
    EventFixture::new("modEventReport", &held)
        .insert(&pool)
        .await;
    let q = format!("uri={}", enc(&held.uri().unwrap()));
    let (status, v) = e.get(moderation::GET_RECORD, &q, Some(&t)).await;
    assert_eq!(status, 200, "{v}");
    assert!(v["value"]["cairnRedacted"].is_object(), "{v}");
}

#[crate::testing::cairn_test]
async fn read_endpoints_write_nothing_and_admit_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let s = seed(&pool).await;
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    let author = e.issuer(AUTHOR);
    let before = fingerprint(&pool).await;
    let never = "at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/never";
    for (nsid, q) in [
        (moderation::GET_RECORD, format!("uri={}", enc(never))),
        (moderation::GET_RECORDS, format!("uris={}", enc(never))),
        (
            moderation::GET_RECORD,
            format!("uri={}", enc(&s.text.uri().unwrap())),
        ),
        (moderation::GET_REPO, format!("did={AUTHOR}")),
        (moderation::GET_REPOS, format!("dids={AUTHOR}")),
        (moderation::QUERY_STATUSES, String::new()),
        (moderation::QUERY_EVENTS, String::new()),
        (moderation::GET_EVENT, format!("id={}", s.events[0])),
        (moderation::GET_PROFILE, format!("actor={AUTHOR}")),
    ] {
        let (status, _) = raw(&e, nsid, &q, &t).await;
        assert!(status == 200 || status == 400, "{nsid}: {status}");
    }
    let detail = format!("subject={}", enc(&s.encoded.uri().unwrap()));
    for (nsid, q) in [
        (inbox::LIST_ACTIONED_SUBJECTS, ""),
        (inbox::GET_UNREAD_COUNT, ""),
        (inbox::GET_ACTIONED_SUBJECT, detail.as_str()),
    ] {
        assert_eq!(raw(&e, nsid, q, &author).await.0, 200, "{nsid}");
        // A member's preview of the author reads only.
        let preview = format!("did={AUTHOR}&{q}");
        assert_eq!(raw(&e, nsid, &preview, &t).await.0, 200, "{nsid} preview");
    }
    assert_eq!(
        fingerprint(&pool).await,
        before,
        "no row written or changed"
    );
    // A known DID is answered from its stored identity: no resolution.
    assert!(
        e.plc.requests_to(&format!("/{AUTHOR}")).len() <= 1,
        "only the issuer doc"
    );
    let (status, body) = raw(
        &e,
        moderation::GET_RECORD,
        &format!("uri={}", enc(never)),
        &t,
    )
    .await;
    assert_eq!(status, 400);
    assert!(body.contains("RecordNotFound"), "{body}");
}

#[crate::testing::cairn_test]
async fn which_version_and_batch_shapes(pool: PgPool) {
    let e = env(&pool).await;
    identity(&pool, AUTHOR, "author.example").await;
    // The origin's labeler has acted on the account: its stored rows are
    // this origin's to answer.
    EventFixture::new("modEventComment", &TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    let p = TestSubject::public_post(AUTHOR, "v");
    let old = version(&pool, &p, &json!({"text": "old", "createdAt": "x"})).await;
    let new = version(&pool, &p, &json!({"text": "new", "createdAt": "y"})).await;
    sqlx::query("INSERT INTO subject_record_state (uri, did, current_cid) VALUES ($1, $2, $3)")
        .bind(p.uri())
        .bind(AUTHOR)
        .bind(&new)
        .execute(&pool)
        .await
        .unwrap();
    let uri = enc(&p.uri().unwrap());
    let (_, v) = e
        .get(moderation::GET_RECORD, &format!("uri={uri}"), Some(&t))
        .await;
    assert_eq!(
        (v["cid"].clone(), v["value"]["text"].clone()),
        (json!(new), json!("new"))
    );
    assert_eq!(v["repo"]["handle"], "author.example");
    assert_eq!(v["repo"]["relatedRecords"], json!([]));
    let (_, v) = e
        .get(
            moderation::GET_RECORD,
            &format!("uri={uri}&cid={old}"),
            Some(&t),
        )
        .await;
    assert_eq!(v["value"]["text"], "old");
    let (status, v) = e
        .get(
            moderation::GET_RECORD,
            &format!("uri={uri}&cid=bafyreinotheld"),
            Some(&t),
        )
        .await;
    assert_eq!((status, v["error"].clone()), (400, json!("RecordNotFound")));
    let missing = enc("at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/none");
    let (_, v) = e
        .get(
            moderation::GET_RECORDS,
            &format!("uris={missing}&uris={uri}"),
            Some(&t),
        )
        .await;
    assert_eq!(
        v["records"][0]["$type"],
        "tools.ozone.moderation.defs#recordViewNotFound"
    );
    assert_eq!(
        v["records"][1]["$type"],
        "tools.ozone.moderation.defs#recordViewDetail"
    );
    assert_eq!(v["records"][1]["cid"], json!(new));
}

#[crate::testing::cairn_test]
async fn repos_from_stored_identity_or_resolution_only(pool: PgPool) {
    let e = env(&pool).await;
    identity(&pool, AUTHOR, "author.example").await;
    // The origin's labeler has acted on the account.
    EventFixture::new("modEventComment", &TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    let stranger = "did:plc:strangerzaaaaaaaaaaaaaaa";
    e.plc.script(
        "GET",
        &format!("/{stranger}"),
        [Reply::json(
            200,
            &json!({"id": stranger, "alsoKnownAs": ["at://stranger.example"]}),
        )],
    );
    let (_, v) = e
        .get(moderation::GET_REPO, &format!("did={AUTHOR}"), Some(&t))
        .await;
    assert_eq!(v["handle"], "author.example");
    assert_eq!(v["moderation"], json!({}));
    let before = fingerprint(&pool).await;
    let (_, v) = e
        .get(moderation::GET_REPO, &format!("did={stranger}"), Some(&t))
        .await;
    assert_eq!(v["handle"], "stranger.example");
    assert_eq!(
        fingerprint(&pool).await,
        before,
        "identity only, nothing stored"
    );
    let (status, v) = e
        .get(
            moderation::GET_REPO,
            "did=did:plc:nobodyatallzaaaaaaaaaaaa",
            Some(&t),
        )
        .await;
    assert_eq!((status, v["error"].clone()), (400, json!("RepoNotFound")));
    let (_, v) = e
        .get(
            moderation::GET_REPOS,
            &format!("dids={AUTHOR}&dids=did:plc:nobodyatallzaaaaaaaaaaaa"),
            Some(&t),
        )
        .await;
    assert_eq!(
        v["repos"][0]["$type"],
        "tools.ozone.moderation.defs#repoViewDetail"
    );
    assert_eq!(
        v["repos"][1]["$type"],
        "tools.ozone.moderation.defs#repoViewNotFound"
    );
    // getProfile: by DID or handle; never AccountTakedown.
    let acct = TestSubject::account(AUTHOR);
    let id = add_status(&pool, &acct, None).await;
    set(
        &pool,
        "UPDATE moderation_subject_status SET takendown = true WHERE id = $1",
        id,
    )
    .await;
    for actor in [AUTHOR, "Author.Example"] {
        let (status, v) = e
            .get(moderation::GET_PROFILE, &format!("actor={actor}"), Some(&t))
            .await;
        assert_eq!(status, 200);
        assert_eq!(v, json!({"did": AUTHOR, "handle": "author.example"}));
    }
    let (status, v) = e
        .get(
            moderation::GET_PROFILE,
            "actor=did:plc:nobodyatallzaaaaaaaaaaaa",
            Some(&t),
        )
        .await;
    assert_eq!((status, v["error"].clone()), (400, json!("InvalidRequest")));
}

#[crate::testing::cairn_test]
async fn query_statuses_filters_mapping_and_paging(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    let a = TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    let r1 = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let r2 = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "2");
    let r3 = TestSubject::public_post("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", "3");
    let ids = [
        add_status(&pool, &a, None).await,
        add_status(&pool, &r1, Some("bafyr1")).await,
        add_status(&pool, &r2, Some("bafyr2")).await,
        add_status(&pool, &r3, Some("bafyr3")).await,
    ];
    set(
        &pool,
        "UPDATE moderation_subject_status SET appealed = true, tags = '{lang:en,x}' WHERE id = $1",
        ids[1],
    )
    .await;
    set(&pool, "UPDATE moderation_subject_status SET appealed = false, review_state = 'escalated' WHERE id = $1", ids[2]).await;
    set(&pool, "UPDATE moderation_subject_status SET mute_until = clock_timestamp() + interval '1 hour' WHERE id = $1", ids[3]).await;
    let q = |query: &'static str| {
        let e = &e;
        let t = &t;
        async move {
            let (status, v) = e.get(moderation::QUERY_STATUSES, query, Some(t)).await;
            assert_eq!(status, 200, "{query}: {v}");
            v["subjectStatuses"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["id"].as_i64().unwrap())
                .collect::<Vec<_>>()
        }
    };
    let mut all = q("").await;
    all.sort();
    assert_eq!(all, [ids[0], ids[1], ids[2]], "the muted subject is hidden");
    assert_eq!(q("appealed=true").await, [ids[1]]);
    let mut never = q("appealed=false").await;
    never.sort();
    assert_eq!(never, [ids[0]], "false matches never appealed only");
    assert_eq!(q("onlyMuted=true&includeMuted=true").await, [ids[3]]);
    assert_eq!(q("includeMuted=true").await.len(), 4);
    assert_eq!(
        q("reviewState=tools.ozone.moderation.defs%23reviewEscalated").await,
        [ids[2]]
    );
    assert_eq!(
        q("subject=did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await,
        [ids[0]]
    );
    let mut user = q("subject=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&includeAllUserRecords=true").await;
    user.sort();
    assert_eq!(user, [ids[0], ids[1], ids[2]]);
    assert_eq!(q("tags=lang:en%26%26x").await, [ids[1]]);
    assert!(q("tags=lang:en%26%26y").await.is_empty());
    assert_eq!(q("subjectType=account").await, [ids[0]]);
    // Paging: one at a time, every row once.
    let mut seen = Vec::new();
    let mut cur: Option<String> = None;
    for _ in 0..5 {
        let query = match &cur {
            Some(c) => format!("limit=1&cursor={}", enc(c)),
            None => "limit=1".into(),
        };
        let (_, v) = e.get(moderation::QUERY_STATUSES, &query, Some(&t)).await;
        seen.extend(
            v["subjectStatuses"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["id"].as_i64().unwrap()),
        );
        cur = v["cursor"].as_str().map(str::to_owned);
        if cur.is_none() {
            break;
        }
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen, [ids[0], ids[1], ids[2]]);
    // Shape and refusals.
    let (_, v) = e
        .get(
            moderation::QUERY_STATUSES,
            "subject=at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1",
            Some(&t),
        )
        .await;
    let s = &v["subjectStatuses"][0];
    assert_eq!(
        s["subject"],
        json!({"$type": "com.atproto.repo.strongRef", "uri": "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1", "cid": "bafyr1"})
    );
    assert_eq!(s["reviewState"], "tools.ozone.moderation.defs#reviewOpen");
    assert_eq!(s["appealed"], true);
    assert_eq!(
        e.get(moderation::QUERY_STATUSES, "reviewState=open", Some(&t))
            .await
            .0,
        400
    );
    let outsider = e.issuer("did:plc:outsiderzaaaaaaaaaaaaaaa");
    assert_eq!(
        e.get(moderation::QUERY_STATUSES, "", Some(&outsider))
            .await
            .0,
        401
    );
}

#[crate::testing::cairn_test]
async fn query_events_filters_shape_and_paging(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    let a = TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    let r = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let report = EventFixture::new("modEventReport", &r)
        .cid("bafyr")
        .report_type("com.atproto.moderation.defs#reasonSpam")
        .comment("looks like spam")
        .insert(&pool)
        .await;
    let label = EventFixture::new("modEventLabel", &a).insert(&pool).await;
    set(
        &pool,
        "UPDATE moderation_event SET create_label_vals = '{spam}' WHERE id = $1",
        label,
    )
    .await;
    let mute = EventFixture::new("modEventMute", &a).insert(&pool).await;
    set(
        &pool,
        "UPDATE moderation_event SET duration_in_hours = 24 WHERE id = $1",
        mute,
    )
    .await;
    let ids = |v: &Value| {
        v["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["id"].as_i64().unwrap())
            .collect::<Vec<_>>()
    };
    let (_, v) = e.get(moderation::QUERY_EVENTS, "", Some(&t)).await;
    assert_eq!(ids(&v), [mute, label, report], "newest first");
    let (_, v) = e
        .get(moderation::QUERY_EVENTS, "sortDirection=asc", Some(&t))
        .await;
    assert_eq!(ids(&v), [report, label, mute]);
    let (_, v) = e
        .get(
            moderation::QUERY_EVENTS,
            "types=tools.ozone.moderation.defs%23modEventLabel",
            Some(&t),
        )
        .await;
    assert_eq!(ids(&v), [label]);
    assert_eq!(v["events"][0]["event"]["createLabelVals"], json!(["spam"]));
    assert_eq!(
        v["events"][0]["subject"]["$type"],
        "com.atproto.admin.defs#repoRef"
    );
    let (_, v) = e
        .get(
            moderation::QUERY_EVENTS,
            "subject=did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            Some(&t),
        )
        .await;
    assert_eq!(ids(&v), [mute, label]);
    let (_, v) = e
        .get(
            moderation::QUERY_EVENTS,
            "subject=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&includeAllUserRecords=true",
            Some(&t),
        )
        .await;
    assert_eq!(ids(&v).len(), 3);
    let (_, v) = e
        .get(
            moderation::QUERY_EVENTS,
            "hasComment=true&comment=nothing||SPAM",
            Some(&t),
        )
        .await;
    assert_eq!(ids(&v), [report]);
    let ev = &v["events"][0];
    assert_eq!(
        ev["event"]["$type"],
        "tools.ozone.moderation.defs#modEventReport"
    );
    assert_eq!(
        ev["event"]["reportType"],
        "com.atproto.moderation.defs#reasonSpam"
    );
    assert_eq!(ev["subject"]["cid"], "bafyr");
    assert_eq!(ev["subjectBlobCids"], json!([]));
    let (_, v) = e
        .get(moderation::QUERY_EVENTS, "addedLabels=spam", Some(&t))
        .await;
    assert_eq!(ids(&v), [label]);
    let (_, v) = e
        .get(moderation::QUERY_EVENTS, "withStrike=true", Some(&t))
        .await;
    assert!(ids(&v).is_empty());
    // Paging.
    let (_, v) = e.get(moderation::QUERY_EVENTS, "limit=2", Some(&t)).await;
    assert_eq!(ids(&v), [mute, label]);
    let c = enc(v["cursor"].as_str().unwrap());
    let (_, v) = e
        .get(
            moderation::QUERY_EVENTS,
            &format!("limit=2&cursor={c}"),
            Some(&t),
        )
        .await;
    assert_eq!(ids(&v), [report]);
    assert!(v.get("cursor").is_none());
    // modEventEmail is a known type now (no email events
    // here, so none match).
    let (status, v) = e
        .get(moderation::QUERY_EVENTS, "types=modEventEmail", Some(&t))
        .await;
    assert_eq!(status, 200);
    assert!(ids(&v).is_empty());
    assert_eq!(
        e.get(moderation::QUERY_EVENTS, "types=modEventDivert", Some(&t))
            .await
            .0,
        400
    );
    assert_eq!(
        e.get(moderation::QUERY_EVENTS, "cursor=junk", Some(&t))
            .await
            .0,
        400
    );
    // getEvent: a $type'd subject and no blobs.
    let (_, v) = e
        .get(moderation::GET_EVENT, &format!("id={report}"), Some(&t))
        .await;
    assert_eq!(
        v["subject"]["$type"],
        "tools.ozone.moderation.defs#recordViewNotFound"
    );
    assert_eq!(v["subjectBlobs"], json!([]));
    let (_, v) = e
        .get(moderation::GET_EVENT, &format!("id={mute}"), Some(&t))
        .await;
    assert_eq!(
        v["subject"]["$type"],
        "tools.ozone.moderation.defs#repoViewNotFound"
    );
    assert_eq!(v["event"]["durationInHours"], 24);
}

/// `modTool` is stored as DAG-CBOR, chained only when set,
/// never in `meta`, and shown by `queryEvents` and `getEvent`.
#[crate::testing::cairn_test]
async fn mod_tool_is_stored_chained_and_shown(pool: PgPool) {
    use crate::db::{OrderedTx, audit};
    use crate::model::events::mod_tool;

    let e = env(&pool).await;
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    let append = |tool: Option<Vec<u8>>, n: i32| {
        let pool = pool.clone();
        async move {
            let mut tx = OrderedTx::begin(&pool).await.unwrap();
            tx.lock_chain_tip().await.unwrap();
            let a = audit::append_event(
                &mut tx,
                &audit::NewEvent {
                    action: "modEventComment".into(),
                    subject_type: "account".into(),
                    subject_did: crate::testing::plc(&format!("s{n}")),
                    comment: Some("c".into()),
                    created_by: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
                    mod_tool: tool,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            a.id
        }
    };
    // A row from before `modTool`, then rows with and without modTool.
    let before = append(None, 1).await;
    let input: Value =
        serde_json::from_str(r#"{"name": "automod", "meta": {"x": 100, "queueId": 2}}"#).unwrap();
    let tool = mod_tool::parse(&input).unwrap();
    let with = append(Some(tool.bytes().to_vec()), 2).await;
    let after = append(None, 3).await;
    assert!(audit::verify(&pool).await.unwrap().is_clean());

    let (bytes, meta): (Option<Vec<u8>>, Value) =
        sqlx::query_as("SELECT mod_tool, meta FROM moderation_event WHERE id = $1")
            .bind(with)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(bytes.as_deref(), Some(tool.bytes()));
    assert!(meta.get("modTool").is_none(), "never in meta: {meta}");
    // Bytes -> JSON -> bytes.
    let json = mod_tool::decode(&bytes.unwrap()).unwrap();
    assert_eq!(json, input);
    assert_eq!(mod_tool::parse(&json).unwrap().bytes(), tool.bytes());

    // queryEvents and getEvent show it; rows without it have no key.
    let (_, v) = e.get(moderation::QUERY_EVENTS, "", Some(&t)).await;
    for ev in v["events"].as_array().unwrap() {
        let id = ev["id"].as_i64().unwrap();
        if id == with {
            assert_eq!(ev["modTool"], input);
        } else {
            assert!([before, after].contains(&id));
            assert!(ev.get("modTool").is_none());
        }
    }
    let (_, v) = e
        .get(moderation::GET_EVENT, &format!("id={with}"), Some(&t))
        .await;
    assert_eq!(v["modTool"], input);

    // Editing the stored bytes breaks that row's link alone.
    let other =
        mod_tool::parse(&serde_json::json!({"name": "automod", "meta": {"x": 101}})).unwrap();
    sqlx::query("UPDATE moderation_event SET mod_tool = $2 WHERE id = $1")
        .bind(with)
        .bind(other.bytes())
        .execute(&pool)
        .await
        .unwrap();
    let report = audit::verify(&pool).await.unwrap();
    // The three events and the env's import `config_change` row.
    assert_eq!(report.rows, 4);
    assert_eq!(report.broken.len(), 1, "{:?}", report.broken);
    assert_eq!(report.broken[0].id, with);
    assert_eq!(report.broken[0].fault, audit::LinkFault::HashMismatch);
    // Clearing it is reported too.
    sqlx::query("UPDATE moderation_event SET mod_tool = NULL WHERE id = $1")
        .bind(with)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(audit::verify(&pool).await.unwrap().broken.len(), 1);
}

#[crate::testing::cairn_test]
async fn the_author_inbox_shows_only_the_callers_actioned_subjects(pool: PgPool) {
    let e = env(&pool).await;
    let s = seed(&pool).await;
    // A label-only takedown.
    sqlx::query("UPDATE moderation_event SET target_services = 'appview' WHERE id = $1")
        .bind(s.events[3])
        .execute(&pool)
        .await
        .unwrap();
    let author = e.issuer(AUTHOR);
    let other = e.issuer("did:plc:otherzaaaaaaaaaaaaaaaaaa");
    let (_, v) = e
        .get(inbox::LIST_ACTIONED_SUBJECTS, "", Some(&author))
        .await;
    let subjects = v["subjects"].as_array().unwrap();
    assert_eq!(
        subjects.len(),
        1,
        "only reported subjects are not listed: {v}"
    );
    let sv = &subjects[0];
    assert_eq!(sv["subject"]["uri"], json!(s.encoded.uri()));
    assert_eq!(sv["src"], "did:web:mod.example");
    assert_eq!(
        sv["enforcement"],
        json!({"state": "removed", "scope": "app"})
    );
    assert_eq!(sv["latestAction"]["type"], "contentRemoved");
    assert_eq!(sv["latestAction"]["scope"], "app");
    assert_eq!(sv["actionCount"], 1);
    assert_eq!(sv["isRead"], false);
    let (_, v) = e.get(inbox::LIST_ACTIONED_SUBJECTS, "", Some(&other)).await;
    assert_eq!(v["subjects"], json!([]));
    for filter in ["pending", "resolved"] {
        let (_, v) = e
            .get(
                inbox::LIST_ACTIONED_SUBJECTS,
                &format!("filter={filter}"),
                Some(&author),
            )
            .await;
        assert_eq!(v["subjects"], json!([]), "{filter}");
    }
    let (status, _) = e
        .get(
            inbox::LIST_ACTIONED_SUBJECTS,
            "did=did:plc:otherzaaaaaaaaaaaaaaaaaa",
            Some(&author),
        )
        .await;
    assert_eq!(status, 403);
    // Detail: the owner only, actioned subjects only.
    let q = format!("subject={}", enc(&s.encoded.uri().unwrap()));
    let (status, v) = e.get(inbox::GET_ACTIONED_SUBJECT, &q, Some(&author)).await;
    assert_eq!(status, 200);
    assert_eq!(v["actions"][0]["type"], "contentRemoved");
    assert_eq!(v["actions"][0]["id"], s.events[3]);
    assert!(v.get("record").is_none());
    let (status, v) = e.get(inbox::GET_ACTIONED_SUBJECT, &q, Some(&other)).await;
    assert_eq!((status, v["error"].clone()), (400, json!("NotFound")));
    let reported_only = format!("subject={}", enc(&s.text.uri().unwrap()));
    let (status, _) = e
        .get(inbox::GET_ACTIONED_SUBJECT, &reported_only, Some(&author))
        .await;
    assert_eq!(status, 400);
    // A takedown that wrote a PDS push (target_services null): network.
    sqlx::query("UPDATE moderation_event SET target_services = NULL WHERE id = $1")
        .bind(s.events[3])
        .execute(&pool)
        .await
        .unwrap();
    let (_, v) = e.get(inbox::GET_ACTIONED_SUBJECT, &q, Some(&author)).await;
    assert_eq!(v["actions"][0]["scope"], "network");
    assert_eq!(v["enforcement"]["scope"], "network");
    // Unread count: the caller's notification rows.
    sqlx::query("DELETE FROM inbox_notification")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO inbox_notification (recipient_did, reason, section, target, source_key, created_at)
         VALUES ($1, 'actionTaken', 'subjects', '{}', $2, clock_timestamp())",
    )
    .bind(AUTHOR)
    .bind(format!("moderation-event:{}:action", s.events[3]))
    .execute(&pool)
    .await
    .unwrap();
    let (_, v) = e.get(inbox::GET_UNREAD_COUNT, "", Some(&author)).await;
    assert_eq!(v["unreadCounts"]["total"], 1);
    assert_eq!(v["unreadCounts"]["subjects"], 1);
    let (_, v) = e.get(inbox::GET_UNREAD_COUNT, "", Some(&other)).await;
    assert_eq!(v["unreadCounts"]["total"], 0);
    assert_eq!(
        e.get(inbox::GET_UNREAD_COUNT, "section=x", Some(&author))
            .await
            .0,
        400
    );
    // Non-members may call the inbox but not the moderator reads.
    assert_eq!(
        e.get(
            moderation::GET_RECORD,
            &q.replace("subject", "uri"),
            Some(&author)
        )
        .await
        .0,
        401
    );
}

/// Write a label event's labels through the store, routed by subject with
/// the env's two labelers.
pub(crate) async fn label_event(
    e: &Env,
    subject: &str,
    cid: Option<&str>,
    create: &[&str],
    negate: &[&str],
) {
    use crate::model::events::{Event, EventType, write_event};
    let subject = if subject.starts_with("did:") {
        crate::model::subject::Subject::account(subject).unwrap()
    } else {
        crate::model::subject::Subject::record(subject).unwrap()
    };
    let mut ev = Event::new(
        EventType::Label,
        subject,
        "did:plc:moderatorzaaaaaaaaaaaaaa",
    );
    ev.subject_cid = cid.map(str::to_owned);
    ev.create_label_vals = create.iter().map(|s| (*s).to_owned()).collect();
    ev.negate_label_vals = negate.iter().map(|s| (*s).to_owned()).collect();
    let mut tx = crate::db::OrderedTx::begin(&e.state.pool).await.unwrap();
    if let Some(uri) = ev.subject.uri() {
        tx.lock_uri(&uri).await.unwrap();
    }
    let w = write_event(&mut tx, &ev).await.unwrap();
    crate::model::labels::emit_for_event(&mut tx, &e.state.labelers, &ev, &w)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// The moderation views list cairn's
/// labels from both labelers, each as the service's own (`src` the service
/// DID) and unsigned; the inbox carries the kryphocron post's label value to
/// its author.
#[crate::testing::cairn_test]
async fn compat_views_show_both_labelers_labels_as_the_services_own(pool: PgPool) {
    let e = env(&pool).await;
    let s = seed(&pool).await;
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    let kryphocron_uri = s.text.uri().unwrap();
    let cid: String = sqlx::query_scalar("SELECT cid FROM subject_snapshot WHERE uri = $1")
        .bind(&kryphocron_uri)
        .fetch_one(&pool)
        .await
        .unwrap();
    label_event(&e, &kryphocron_uri, Some(&cid), &["!hide", "spam"], &[]).await;
    label_event(&e, &kryphocron_uri, Some(&cid), &[], &["spam"]).await;
    label_event(&e, AUTHOR, None, &["rude"], &[]).await;
    // The stored rows: the post's on the kryphocron twin, signed.
    let srcs: Vec<(String, String)> =
        sqlx::query_as("SELECT DISTINCT uri, src FROM label ORDER BY uri")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        srcs,
        [
            (
                kryphocron_uri.clone(),
                super::tests::KRYPHOCRON_DID.to_owned()
            ),
            (AUTHOR.to_owned(), "did:web:mod.example".to_owned())
        ]
    );

    let (_, v) = e
        .get(
            moderation::GET_RECORD,
            &format!("uri={}", enc(&kryphocron_uri)),
            Some(&t),
        )
        .await;
    let labels = v["labels"].as_array().unwrap();
    assert_eq!(labels.len(), 1, "the negated value is not shown: {v}");
    let l = &labels[0];
    assert_eq!(l["val"], "!hide");
    assert_eq!(l["src"], "did:web:mod.example");
    assert_eq!(l["uri"], kryphocron_uri.as_str());
    assert_eq!(l["cid"], cid.as_str());
    assert!(l.get("sig").is_none(), "unsigned: {l}");
    assert!(l["cts"].is_string());
    // getRecords carries them too.
    let (_, v) = e
        .get(
            moderation::GET_RECORDS,
            &format!("uris={}", enc(&kryphocron_uri)),
            Some(&t),
        )
        .await;
    assert_eq!(v["records"][0]["labels"][0]["val"], "!hide");
    // A public post with no labels: an empty list.
    let (_, v) = e
        .get(
            moderation::GET_RECORD,
            &format!("uri={}", enc(&s.public.uri().unwrap())),
            Some(&t),
        )
        .await;
    assert_eq!(v["labels"], json!([]));
    // getRepo: the account's (public) labels.
    let (_, v) = e
        .get(moderation::GET_REPO, &format!("did={AUTHOR}"), Some(&t))
        .await;
    assert_eq!(v["labels"][0]["val"], "rude");
    assert_eq!(v["labels"][0]["src"], "did:web:mod.example");
    assert!(v["labels"][0].get("sig").is_none());

    // The author's inbox reads the kryphocron post's labels from the kryphocron
    // twin: the value, never a label object.
    let author = e.issuer(AUTHOR);
    let (status, v) = e
        .get(
            inbox::GET_ACTIONED_SUBJECT,
            &format!("subject={}", enc(&kryphocron_uri)),
            Some(&author),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["enforcement"]["labels"], json!(["!hide"]), "{v}");
    assert_eq!(v["enforcement"]["state"], "labeled");
    assert!(!v.to_string().contains("\"cts\""), "values only: {v}");
}

/// Read-time "now" is the database clock: a mute ending 2 minutes from the
/// database's now hides the subject, one that ended 2 minutes ago does not;
/// a suspension the same way. On a host skewed 5 minutes either way an
/// application-clock reading would flip one of them.
async fn check_read_time_on_db_clock(e: &Env, pool: &PgPool) {
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    let running = TestSubject::account("did:plc:runningzaaaaaaaaaaaaaaaa");
    let ended = TestSubject::account("did:plc:endedzaaaaaaaaaaaaaaaaaa");
    let ids = [
        add_status(pool, &running, None).await,
        add_status(pool, &ended, None).await,
    ];
    set(pool, "UPDATE moderation_subject_status SET mute_until = clock_timestamp() + interval '2 minutes', suspend_until = clock_timestamp() + interval '2 minutes', takendown = true WHERE id = $1", ids[0]).await;
    set(pool, "UPDATE moderation_subject_status SET mute_until = clock_timestamp() - interval '2 minutes', suspend_until = clock_timestamp() - interval '2 minutes', takendown = true WHERE id = $1", ids[1]).await;
    let (_, v) = e.get(moderation::QUERY_STATUSES, "", Some(&t)).await;
    let listed: Vec<i64> = v["subjectStatuses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_i64().unwrap())
        .collect();
    assert_eq!(
        listed,
        [ids[1]],
        "the running mute hides; the ended one does not"
    );
    for (s, want) in [(&running, "suspended"), (&ended, "takendown")] {
        EventFixture::new("modEventTakedown", s).insert(pool).await;
        let who = e.issuer(&s.did);
        let (_, v) = e.get(inbox::LIST_ACTIONED_SUBJECTS, "", Some(&who)).await;
        assert_eq!(v["subjects"][0]["enforcement"]["state"], want, "{}", s.did);
    }
}

#[crate::testing::cairn_test]
async fn read_time_is_the_database_clock(pool: PgPool) {
    let e = env(&pool).await;
    check_read_time_on_db_clock(&e, &pool).await;
}

#[crate::testing::cairn_test]
async fn read_time_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        sqlx::query("TRUNCATE moderation_event, moderation_subject_status, member CASCADE")
            .execute(&pool)
            .await
            .unwrap();
        skew::run_skewed("xrpc::compat_tests::skewed_child", offset, &url);
    }
}

/// A status row for `s` in labeler `labeler`'s case space.
async fn add_status_in(pool: &PgPool, labeler: i64, s: &TestSubject) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, last_reported_at, created_at, updated_at,
              labeler_id)
         VALUES ($1, $2, 'open', clock_timestamp(), clock_timestamp(), clock_timestamp(), $3)
         RETURNING id",
    )
    .bind(&s.did)
    .bind(&s.record_path)
    .bind(labeler)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Every `tools.ozone.moderation.*` read on a
/// moderation labeler's origin answers from its own case space: its events,
/// its status rows (with its own strike totals), and another labeler's
/// event id answers as a missing one.
#[crate::testing::cairn_test]
async fn moderation_reads_answer_from_the_origins_case_space(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    let l2 = e.second_labeler().await;
    let a = TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    let r = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    identity(&pool, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "a.example").await;
    version(
        &pool,
        &r,
        &json!({"$type": "app.bsky.feed.post", "text": "hi",
                "createdAt": "2026-11-01T00:00:00.000Z"}),
    )
    .await;
    let p_status = add_status_in(&pool, 1, &a).await;
    let l2_status = add_status_in(&pool, 2, &a).await;
    let l2_record = add_status_in(&pool, 2, &r).await;
    sqlx::query(
        "INSERT INTO account_strike (did, active_strike_count, total_strike_count, labeler_id)
         VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 3, 4, 2)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let p_ev = EventFixture::new("modEventComment", &a)
        .comment("primary")
        .insert(&pool)
        .await;
    let l2_ev = EventFixture::new("modEventComment", &a)
        .comment("eu")
        .labeler(2)
        .insert(&pool)
        .await;
    let ids = |v: &Value, key: &str| {
        v[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["id"].as_i64().unwrap())
            .collect::<Vec<_>>()
    };
    // queryEvents.
    let (_, v) = e.get(moderation::QUERY_EVENTS, "", Some(&t)).await;
    assert_eq!(ids(&v, "events"), [p_ev]);
    let (_, v) = l2.get(moderation::QUERY_EVENTS, "", Some(&t)).await;
    assert_eq!(ids(&v, "events"), [l2_ev]);
    // getEvent: another labeler's id is not found.
    let (status, _) = e
        .get(moderation::GET_EVENT, &format!("id={l2_ev}"), Some(&t))
        .await;
    assert_eq!(status, 400);
    let (status, v) = l2
        .get(moderation::GET_EVENT, &format!("id={l2_ev}"), Some(&t))
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["event"]["comment"], "eu");
    // The event's subject view carries the event labeler's status.
    assert_eq!(v["subject"]["moderation"]["subjectStatus"]["id"], l2_status);
    let (status, _) = l2
        .get(moderation::GET_EVENT, &format!("id={p_ev}"), Some(&t))
        .await;
    assert_eq!(status, 400);
    // queryStatuses, with each labeler's own strike totals.
    let (_, v) = e
        .get(
            moderation::QUERY_STATUSES,
            "includeAllUserRecords=true&subject=did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            Some(&t),
        )
        .await;
    assert_eq!(ids(&v, "subjectStatuses"), [p_status]);
    assert!(v["subjectStatuses"][0].get("accountStrike").is_none());
    let (_, v) = l2.get(moderation::QUERY_STATUSES, "", Some(&t)).await;
    let mut got = ids(&v, "subjectStatuses");
    got.sort_unstable();
    assert_eq!(got, [l2_status, l2_record]);
    let (_, v) = l2
        .get(
            moderation::QUERY_STATUSES,
            "subject=did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            Some(&t),
        )
        .await;
    assert_eq!(
        v["subjectStatuses"][0]["accountStrike"]["activeStrikeCount"],
        3
    );
    // getRepo and getRecord: the origin's status row, or none.
    let (_, v) = e
        .get(
            moderation::GET_REPO,
            "did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            Some(&t),
        )
        .await;
    assert_eq!(v["moderation"]["subjectStatus"]["id"], p_status);
    let (_, v) = l2
        .get(
            moderation::GET_REPO,
            "did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            Some(&t),
        )
        .await;
    assert_eq!(v["moderation"]["subjectStatus"]["id"], l2_status);
    let uri = format!("uri={}", enc(&r.uri().unwrap()));
    let (status, v) = e.get(moderation::GET_RECORD, &uri, Some(&t)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["moderation"], json!({}));
    let (_, v) = l2.get(moderation::GET_RECORD, &uri, Some(&t)).await;
    assert_eq!(v["moderation"]["subjectStatus"]["id"], l2_record);
    assert_eq!(v["repo"]["moderation"]["subjectStatus"]["id"], l2_status);
}

#[tokio::test]
#[ignore = "run by read_time_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    let e = env(&pool).await;
    check_read_time_on_db_clock(&e, &pool).await;
    skew::ok();
}
