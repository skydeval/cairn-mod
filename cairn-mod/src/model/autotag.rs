//! The auto-taggers (Ozone's).
//!
//! [`run`] is the tag-service step in the event transaction of
//! `createReport` and of every `emitEvent` type, after the triggering fold
//! and the `reportAction` step: the initial `report:` tag of a report, then
//! the language tagger (`lang:`) and the embed tagger (`embed:`), each only
//! when the subject's status row exists and has no tag with its prefix
//! (and `lang:` only on the subjects [`lang_subject`] takes: never a message
//! or conversation, and a record only of the configured types);
//! tags already present are dropped, and what remains is one `modEventTag`
//! by the service DID with no comment or duration, through the common event
//! path (it may create the status row). It passes no protected-tag check and
//! writes no notification.
//!
//! **A tag never costs the event.** The step runs in a savepoint: if the
//! database or the event path refuses it, only the tags are undone
//! (`autotag_failed` in the log) and the triggering report or takedown
//! stands.
//!
//! **An author's `langs`** are the author's own text: only primary subtags of
//! 1 to 8 ASCII letters or digits are kept, at most [`MAX_LANGS`] distinct
//! ones.
//!
//! **What a tagger reads.** The record taggers read cairn's stored
//! snapshot (the event's CID, else the URI's current version), always
//! through [`crate::xrpc::compat::compat_value`], so a kryphocron-tier value
//! reaches them with its gated fields (`text`, `facets`, `embed`,
//! `encodedContent`) removed: nothing here can read or decode them. A
//! kryphocron post no report opened ([`crate::model::opened`]) is not read at
//! all and gets no `lang:` tag, not even `lang:und`. The
//! account language comes from an author feed fetched before the
//! transaction ([`Feed`]); no network call is made inside it.

#![deny(clippy::wildcard_enum_match_arm)]

use std::sync::OnceLock;

use proto_blue::syntax::Nsid;
use serde_json::Value;
use sqlx::PgConnection;

use crate::config::TagsConfig;
use crate::db::{OrderedTx, TxError};
use crate::model::events::{Event, EventError, EventType, read_status, write_event};
use crate::model::opened::{self, Reader};
use crate::model::record::{decode_block, value_to_json};
use crate::model::subject::{RecordPath, Subject, SubjectKind};
use crate::xrpc::compat::{compat_value, split_uri};

/// The `lang:` prefix.
pub const LANG: &str = "lang:";
/// The `embed:` prefix.
pub const EMBED: &str = "embed:";
/// At most this many languages are tagged on one subject.
pub const MAX_LANGS: usize = 10;
/// The step's savepoint.
const SAVEPOINT: &str = "autotag";
/// The `report:` prefix.
pub const REPORT: &str = "report:";

/// The reason prefixes removed from a `report:` tag, in order: Ozone's two, then cairn's own lexicon's.
const REASON_PREFIXES: [&str; 3] = [
    "com.atproto.moderation.defs#reason",
    "tools.ozone.report.defs#reason",
    "tools.cairn.report.defs#reason",
];

/// `getTagForReport`: each prefix's first occurrence removed, then each
/// lowercase letter followed by an uppercase one split by `-`, lowercased.
pub fn report_tag(reason: &str) -> String {
    let mut s = reason.to_owned();
    for p in REASON_PREFIXES {
        if let Some(i) = s.find(p) {
            s.replace_range(i..i + p.len(), "");
        }
    }
    let mut out = String::with_capacity(s.len() + 4);
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        out.push(c);
        // JavaScript's /([a-z])([A-Z])/g: pairs do not overlap.
        if c.is_ascii_lowercase() && chars.get(i + 1).is_some_and(char::is_ascii_uppercase) {
            out.push('-');
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        i += 1;
    }
    format!("{REPORT}{}", out.to_lowercase())
}

/// Ozone's ISO 639-3 → 639-1 table,
/// copied verbatim and read as it is.
const LANGUAGE_DATA: &str = include_str!("language-data.ts");

fn code_table() -> &'static Vec<(String, String)> {
    static TABLE: OnceLock<Vec<(String, String)>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut out = Vec::new();
        let mut rest = LANGUAGE_DATA;
        while let Some(i) = rest.find("code3: '") {
            rest = &rest[i + 8..];
            let Some(end) = rest.find('\'') else { break };
            let code3 = rest[..end].to_owned();
            let Some(j) = rest.find("code2: '") else {
                break;
            };
            let after = &rest[j + 8..];
            let Some(end2) = after.find('\'') else { break };
            out.push((code3, after[..end2].to_owned()));
            rest = after;
        }
        out
    })
}

/// `code3ToCode2`: a 3-letter code's table `code2` when it is non-empty,
/// else the code itself; any other code unchanged. Quirks kept: a `code2`
/// of `' '` gives `' '`; a code not in the table (`cmn`) is kept.
pub fn code3_to_code2(lang: &str) -> String {
    if lang.chars().count() == 3
        && let Some((_, c2)) = code_table().iter().find(|(c3, _)| c3 == lang)
        && !c2.is_empty()
    {
        return c2.clone();
    }
    lang.to_owned()
}

/// The top language detected in `text`: `whatlang`'s result with
/// no confidence threshold (as Ozone takes `lande`'s first), its ISO 639-3
/// code mapped through [`code3_to_code2`]. `whatlang` gives nothing for
/// text with no script it knows (digits, emoji), where `lande` always
/// ranks something; the record is then tagged `lang:und` (a deliberate
/// divergence from Ozone).
pub fn detect(text: &str) -> Option<String> {
    whatlang::detect_lang(text).map(|l| code3_to_code2(l.code()))
}

fn str_prop<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// The text the language tagger detects from (`getTextFromRecord`), by the
/// value's `$type`: a list's description or name, a generator's or
/// profile's description or display name, a post's text; trimmed.
pub fn text_of(v: &Value) -> Option<String> {
    fn non_empty(s: Option<&str>) -> Option<&str> {
        s.filter(|s| !s.is_empty())
    }
    let t = match str_prop(v, "$type") {
        Some("app.bsky.graph.list") => {
            non_empty(str_prop(v, "description")).or_else(|| str_prop(v, "name"))
        }
        Some("app.bsky.feed.generator" | "app.bsky.actor.profile") => {
            non_empty(str_prop(v, "description")).or_else(|| str_prop(v, "displayName"))
        }
        Some("app.bsky.feed.post") => str_prop(v, "text"),
        _ => None,
    }?;
    Some(t.trim().to_owned())
}

/// The primary subtags of `langs` (each before the first `-`) that are 1 to 8
/// ASCII letters or digits, distinct, the first [`MAX_LANGS`].
fn primary_subtags<'a>(langs: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in langs {
        let l = l.split('-').next().unwrap_or_default();
        let ok = (1..=8).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric());
        if ok && !out.iter().any(|x| x == l) {
            out.push(l.to_owned());
            if out.len() == MAX_LANGS {
                break;
            }
        }
    }
    out
}

/// A record's languages: its `langs` (each before the first `-`; one that is
/// no language subtag is skipped) when any is left, else the detected
/// language of its text.
pub fn record_langs(v: &Value) -> Vec<String> {
    let langs: Vec<String> = v
        .get("langs")
        .and_then(Value::as_array)
        .map(|a| primary_subtags(a.iter().filter_map(Value::as_str)))
        .unwrap_or_default();
    if !langs.is_empty() {
        return langs;
    }
    text_of(v)
        .filter(|t| !t.is_empty())
        .and_then(|t| detect(&t))
        .into_iter()
        .collect()
}

/// The embed tag of an `app.bsky.feed.post` value (Ozone's): from
/// `embed.$type` (a `recordWithMedia` read through its `media`); a value that
/// is not a post gives nothing.
pub fn embed_tags(v: &Value) -> Vec<String> {
    if str_prop(v, "$type") != Some("app.bsky.feed.post") || !v["text"].is_string() {
        return Vec::new();
    }
    let Some(embed) = v.get("embed") else {
        return Vec::new();
    };
    let content = if str_prop(embed, "$type") == Some("app.bsky.embed.recordWithMedia") {
        embed.get("media").unwrap_or(&Value::Null)
    } else {
        embed
    };
    match str_prop(content, "$type") {
        Some("app.bsky.embed.images") => vec![format!("{EMBED}image")],
        Some("app.bsky.embed.video") => vec![format!("{EMBED}video")],
        Some("app.bsky.embed.external") => vec![format!("{EMBED}external")],
        _ => Vec::new(),
    }
}

/// The author feed's languages, fetched before the transaction:
/// each item's post `langs`. `None` when it was not fetched or the fetch
/// failed, which gives no `lang:` tag for an account or profile.
pub type Feed = Option<Vec<Vec<String>>>;

/// The stored value of the event's subject record, redacted.
async fn stored_value(conn: &mut PgConnection, ev: &Event) -> Result<Option<Value>, sqlx::Error> {
    let Some(r) = record_of(ev) else {
        return Ok(None);
    };
    let uri = format!("at://{}/{}", ev.subject.did(), r.path());
    let collection = split_uri(&uri)
        .map(|(_, c, _)| c.to_owned())
        .unwrap_or_default();
    let mut block: Option<Vec<u8>> = None;
    if let Some(cid) = &ev.subject_cid {
        block = sqlx::query_scalar(
            "SELECT value_cbor FROM subject_snapshot WHERE uri = $1 AND cid = $2",
        )
        .bind(&uri)
        .bind(cid)
        .fetch_optional(&mut *conn)
        .await?;
    }
    if block.is_none() {
        block = crate::model::snapshot::current_version(&mut *conn, &uri)
            .await?
            .map(|v| v.value_cbor);
    }
    Ok(block
        .and_then(|b| decode_block(&b).ok())
        .map(|v| compat_value(&collection, value_to_json(&v))))
}

/// The record part of a record subject.
fn record_of(ev: &Event) -> Option<&RecordPath> {
    match ev.subject.kind() {
        SubjectKind::Record(r) => Some(r),
        SubjectKind::Account
        | SubjectKind::Message { .. }
        | SubjectKind::Convo { .. }
        | SubjectKind::Umbrae(_) => None,
    }
}

/// `[tags] language_tag_record_types`: the record types that get an
/// automatic `lang:` tag. Each entry is an NSID, a namespace (`ns.*`) or `*`;
/// no entry is no record type.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecordTypes(Vec<String>);

impl RecordTypes {
    /// The checked entries, each trimmed; the index of the first malformed
    /// one otherwise.
    ///
    /// # Errors
    ///
    /// An entry that is no NSID, `ns.*` or `*`.
    pub fn parse<'a>(entries: impl IntoIterator<Item = &'a str>) -> Result<Self, usize> {
        entries
            .into_iter()
            .enumerate()
            .map(|(i, e)| {
                let e = e.trim();
                // A namespace is one if an NSID can be made in it.
                let ok = e == "*"
                    || match e.strip_suffix(".*") {
                        Some(ns) => Nsid::new(&format!("{ns}.record")).is_ok(),
                        None => Nsid::new(e).is_ok(),
                    };
                if ok { Ok(e.to_owned()) } else { Err(i) }
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Whether `collection` is one of them.
    pub fn takes(&self, collection: &str) -> bool {
        self.0.iter().any(|p| match p.strip_suffix('*') {
            // `*`, or `ns.` with its dot, so `a.b.*` does not take `a.bc.d`.
            Some(prefix) => collection.starts_with(prefix),
            None => collection == p,
        })
    }
}

/// Whether `subject` may get an automatic `lang:` tag: an account always, a
/// record (an Umbrae post included) when `types` is unset or takes its
/// collection, a message or conversation never.
pub fn lang_subject(subject: &Subject, types: Option<&RecordTypes>) -> bool {
    let takes = |collection: &str| types.is_none_or(|t| t.takes(collection));
    match subject.kind() {
        SubjectKind::Account => true,
        SubjectKind::Record(r) => takes(r.collection()),
        SubjectKind::Umbrae(h) => takes(h.collection()),
        SubjectKind::Message { .. } | SubjectKind::Convo { .. } => false,
    }
}

/// Whether the subject is an account or its `app.bsky.actor.profile/self`,
/// whose language comes from the author feed.
pub fn feed_subject(ev: &Event) -> bool {
    match ev.subject.kind() {
        SubjectKind::Account => true,
        SubjectKind::Record(r) => r.collection() == "app.bsky.actor.profile" && r.rkey() == "self",
        SubjectKind::Message { .. } | SubjectKind::Convo { .. } | SubjectKind::Umbrae(_) => false,
    }
}

/// The tags the taggers would add for `ev` against the folded status row's
/// `tags` (`None`: no row), before dropping those present.
async fn build(
    conn: &mut PgConnection,
    ev: &Event,
    tags: Option<&[String]>,
    cfg: &TagsConfig,
    feed: &Feed,
) -> Result<Vec<String>, sqlx::Error> {
    let mut out = Vec::new();
    if ev.kind == EventType::Report
        && !cfg.report_tags_disabled
        && let Some(r) = &ev.report_type
    {
        out.push(report_tag(r));
    }
    let Some(tags) = tags else {
        return Ok(out);
    };
    let lacks = |p: &str| !tags.iter().any(|t| t.starts_with(p));
    let lang_applies =
        lacks(LANG)
            && lang_subject(&ev.subject, cfg.language_tag_record_types.as_ref())
            && opened::may_read(&mut *conn, Reader::Worker, &ev.subject).await?;
    let embed_applies =
        lacks(EMBED) && record_of(ev).is_some_and(|r| r.collection() == "app.bsky.feed.post");
    if !lang_applies && !embed_applies {
        return Ok(out);
    }
    let value = stored_value(conn, ev).await?;
    if lang_applies {
        let mut langs: Vec<String> = Vec::new();
        let mut feed_ok = true;
        if feed_subject(ev) {
            match feed {
                Some(items) => {
                    langs = primary_subtags(items.iter().flatten().map(String::as_str));
                }
                // No prefetched feed: no `lang:` tag (Ozone's failure).
                None => feed_ok = false,
            }
        }
        if feed_ok {
            if let Some(v) = &value {
                langs.extend(record_langs(v));
            }
            let mut seen: Vec<String> = Vec::new();
            for l in langs {
                if seen.len() < MAX_LANGS && !seen.contains(&l) {
                    seen.push(l);
                }
            }
            if seen.is_empty() {
                out.push(format!("{LANG}und"));
            } else {
                out.extend(seen.into_iter().map(|l| format!("{LANG}{l}")));
            }
        }
    }
    if embed_applies && let Some(v) = &value {
        out.extend(embed_tags(v));
    }
    Ok(out)
}

/// The tag-service step for `ev` in `tx` (module docs), by `service_did`.
/// Returns the tag event's id, if one was written. A failure to tag undoes
/// the tags alone, in a savepoint, and is logged.
///
/// # Errors
///
/// The transaction cannot go on (the savepoint cannot be made or rolled back
/// to: the connection is gone), or a step out of the lock order.
pub async fn run(
    tx: &mut OrderedTx,
    ev: &Event,
    service_did: &str,
    cfg: &TagsConfig,
    feed: &Feed,
) -> Result<Option<i64>, EventError> {
    tx.savepoint(SAVEPOINT).await?;
    let error = match tag(tx, ev, service_did, cfg, feed).await {
        Ok(id) => {
            tx.release_savepoint(SAVEPOINT).await?;
            return Ok(id);
        }
        Err(EventError::Tx(TxError::Order(e))) => return Err(e.into()),
        Err(EventError::Tx(TxError::Db(e))) => crate::error::Error::from(e).to_string(),
        Err(EventError::Refused(e)) => e.body().error.to_string(),
    };
    tx.rollback_to_savepoint(SAVEPOINT).await?;
    tracing::warn!(event = "autotag_failed", action = ev.kind.action(), %error);
    Ok(None)
}

/// [`run`]'s tag event, inside its savepoint.
async fn tag(
    tx: &mut OrderedTx,
    ev: &Event,
    service_did: &str,
    cfg: &TagsConfig,
    feed: &Feed,
) -> Result<Option<i64>, EventError> {
    let conn = tx.after_chain_tip()?;
    let status = read_status(conn, ev.labeler_id, &ev.subject).await?;
    let present: Vec<String> = status.as_ref().map(|s| s.tags.clone()).unwrap_or_default();
    let tags = build(
        conn,
        ev,
        status.as_ref().map(|s| s.tags.as_slice()),
        cfg,
        feed,
    )
    .await?;
    let mut add: Vec<String> = Vec::new();
    for t in tags {
        if !present.contains(&t) && !add.contains(&t) {
            add.push(t);
        }
    }
    if add.is_empty() {
        return Ok(None);
    }
    let mut out = Event::new(EventType::Tag, ev.subject.clone(), service_did);
    out.subject_cid.clone_from(&ev.subject_cid);
    out.add_tags = add;
    // The tag event belongs to the triggering event's case space.
    out.labeler_id = ev.labeler_id;
    Ok(Some(write_event(tx, &out).await?.event_id))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn report_tags() {
        for (reason, tag) in [
            ("com.atproto.moderation.defs#reasonSpam", "report:spam"),
            (
                "tools.ozone.report.defs#reasonViolenceThreats",
                "report:violence-threats",
            ),
            (
                "tools.ozone.report.defs#reasonChildSafetyCSAM",
                "report:child-safety-csam",
            ),
            ("tools.ozone.report.defs#reasonAppeal", "report:appeal"),
            ("com.atproto.moderation.defs#reasonAppeal", "report:appeal"),
            (
                "tools.cairn.report.defs#reasonAntiblackHarassment",
                "report:antiblack-harassment",
            ),
            ("customToken", "report:custom-token"),
        ] {
            assert_eq!(report_tag(reason), tag, "{reason}");
        }
    }

    #[test]
    fn the_language_table_keeps_ozones_quirks() {
        assert_eq!(code3_to_code2("eng"), "en");
        assert_eq!(code3_to_code2("zul"), "zu");
        assert_eq!(code3_to_code2("znd"), " ", "a ' ' code2");
        assert_eq!(
            code3_to_code2("ace"),
            "ace",
            "an empty code2 keeps the code"
        );
        assert_eq!(code3_to_code2("cmn"), "cmn", "not in the table");
        assert_eq!(code3_to_code2("en"), "en");
        assert!(code_table().len() > 400);
    }

    #[test]
    fn record_languages_and_embeds() {
        let post = json!({"$type": "app.bsky.feed.post", "text": "hi", "langs": ["en-US", "ja"],
                          "embed": {"$type": "app.bsky.embed.images", "images": []}});
        assert_eq!(record_langs(&post), ["en", "ja"]);
        assert_eq!(embed_tags(&post), ["embed:image"]);
        let rwm = json!({"$type": "app.bsky.feed.post", "text": "",
            "embed": {"$type": "app.bsky.embed.recordWithMedia",
                      "media": {"$type": "app.bsky.embed.video"}}});
        assert_eq!(embed_tags(&rwm), ["embed:video"]);
        let quote = json!({"$type": "app.bsky.feed.post", "text": "",
            "embed": {"$type": "app.bsky.embed.record"}});
        assert!(embed_tags(&quote).is_empty());
        let english = json!({"$type": "app.bsky.feed.post",
            "text": "  The weather is lovely today and we are going for a long walk in the park.  "});
        assert_eq!(record_langs(&english), ["en"], "detected, mapped to 639-1");
        let japanese = json!({"$type": "app.bsky.feed.post", "text": "今日はとても良い天気ですね。散歩に行きましょう。"});
        assert_eq!(record_langs(&japanese), ["ja"]);
        let mandarin =
            json!({"$type": "app.bsky.feed.post", "text": "我们今天去公园散步，天气非常好。"});
        assert_eq!(record_langs(&mandarin), ["cmn"], "cmn is not in the table");
        let list = json!({"$type": "app.bsky.graph.list", "name": "Les meilleurs comptes de cuisine française et de pâtisserie",
                          "description": ""});
        assert_eq!(
            record_langs(&list),
            ["fr"],
            "an empty description falls to the name"
        );
        let undetected = json!({"$type": "app.bsky.feed.post", "text": "12345 🙂🙂"});
        assert!(record_langs(&undetected).is_empty(), "nothing detected");
        let tagged = json!({"$type": "app.bsky.feed.post", "text": "The weather is lovely today.", "langs": ["de"]});
        assert_eq!(record_langs(&tagged), ["de"], "langs win over detection");
        assert!(
            detect("").is_none() && text_of(&json!({"$type": "app.bsky.feed.like"})).is_none(),
            "no text, no detection"
        );
        // A redacted kryphocron post has no text or embed: nothing to read.
        let kryphocron = compat_value(
            "tools.kryphocron.feed.postPrivate",
            json!({"$type": "tools.kryphocron.feed.postPrivate", "text": "secret words here",
                   "embed": {"$type": "app.bsky.embed.images"}, "langs": ["ja"]}),
        );
        assert!(kryphocron.get("text").is_none() && kryphocron.get("embed").is_none());
        assert_eq!(record_langs(&kryphocron), ["ja"]);
        assert!(embed_tags(&kryphocron).is_empty());
        let bare = compat_value(
            "tools.kryphocron.feed.postPrivate",
            json!({"$type": "tools.kryphocron.feed.postPrivate", "text": "words words words"}),
        );
        assert!(
            record_langs(&bare).is_empty(),
            "never detected from a kryphocron post"
        );
    }

    /// Only language subtags are kept, and only so many.
    #[test]
    fn langs_that_are_no_languages_are_skipped() {
        let bad = json!({"$type": "app.bsky.feed.post", "text": "",
            "langs": ["\u{0}", "", "e n", "ninechars", "日本", "en-US", "en"]});
        assert_eq!(record_langs(&bad), ["en"]);
        let none = json!({"$type": "app.bsky.feed.post", "text": "", "langs": ["\u{0}"]});
        assert!(record_langs(&none).is_empty());
        let many: Vec<String> = (0..50_000).map(|n| format!("x{n}")).collect();
        let many = json!({"$type": "app.bsky.feed.post", "text": "", "langs": many});
        assert_eq!(record_langs(&many).len(), MAX_LANGS);
    }

    const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";

    /// Report a stored post with `langs`, tag it and commit; the status
    /// row's tags after.
    async fn reported(pool: &sqlx::PgPool, rkey: &str, langs: Value) -> Vec<String> {
        use crate::model::snapshot::{NewVersion, Provenance, SourceKind, Stored, store_version};
        let uri = format!("at://{DID}/app.bsky.feed.post/{rkey}");
        let value = json!({"$type": "app.bsky.feed.post", "text": "", "langs": langs});
        let mut tx = OrderedTx::begin(pool).await.unwrap();
        tx.lock_uri(&uri).await.unwrap();
        let stored = store_version(
            tx.conn(),
            NewVersion {
                uri: &uri,
                did: DID,
                given_cid: None,
                value: &value,
                source: SourceKind::Pds,
                provenance: Provenance::AuthorPds,
                e5_fallback: false,
                source_relay: None,
                indexed_at: None,
                intake: true,
            },
        )
        .await
        .unwrap();
        let Stored::Version { cid, .. } = stored else {
            panic!("the post is not stored");
        };
        let subject = crate::model::subject::Subject::record(&uri).unwrap();
        let mut ev = Event::new(
            EventType::Report,
            subject.clone(),
            "did:plc:reporterzaaaaaaaaaaaaaaa",
        );
        ev.subject_cid = Some(cid);
        ev.report_type = Some("com.atproto.moderation.defs#reasonSpam".to_owned());
        let written = write_event(&mut tx, &ev).await.unwrap();
        run(
            &mut tx,
            &ev,
            "did:web:mod.example",
            &TagsConfig::default(),
            &None,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let kept: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM moderation_event WHERE id = $1)")
                .bind(written.event_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert!(kept, "the report stands");
        let mut conn = pool.acquire().await.unwrap();
        read_status(&mut conn, ev.labeler_id, &subject)
            .await
            .unwrap()
            .unwrap()
            .tags
    }

    /// A post whose `langs` hold U+0000 is still reported, and tagged.
    #[crate::testing::cairn_test]
    async fn hostile_langs_do_not_stop_a_report(pool: sqlx::PgPool) {
        assert_eq!(
            reported(&pool, "3knul", json!(["\u{0}"])).await,
            ["report:spam", "lang:und"]
        );
        assert_eq!(
            reported(&pool, "3kmix", json!(["\u{0}", "ja"])).await,
            ["report:spam", "lang:ja"]
        );
    }

    /// The database refusing the tag event undoes the tags, not the report,
    /// and the audit chain still verifies.
    #[crate::testing::cairn_test]
    async fn a_failed_tag_event_leaves_the_report(pool: sqlx::PgPool) {
        sqlx::raw_sql(
            "CREATE FUNCTION refuse_tag() RETURNS trigger LANGUAGE plpgsql AS
                 $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
             CREATE TRIGGER refuse_tag BEFORE INSERT ON moderation_event FOR EACH ROW
                 WHEN (NEW.action LIKE '%modEventTag') EXECUTE FUNCTION refuse_tag();",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            reported(&pool, "3kfail", json!(["en"])).await.is_empty(),
            "no tag"
        );
        assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
    }
}
