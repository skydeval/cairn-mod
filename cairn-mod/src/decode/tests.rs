use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::db::OrderedTx;
use crate::db::audit::{NewPrivateView, append_private_view};
use crate::model::record::{encode_block, value_from_json};

const DID: &str = "did:plc:author";
const PP: &str = "tools.kryphocron.feed.postPrivate";
const MARKER: &str = "zq-secret-marker-text";
const BLOB_A: &str = "bafkreihwihm6kpd6zuwhhlro75p5qks5qtrcu55jp3gddbfjsieiv7wuka";
const BLOB_B: &str = "bafkreichzyovokfzmymz36p5jibbjrhsur6n7hjnzxrpbt5jaydp2szvna";

fn uri(rkey: &str) -> String {
    format!("at://{DID}/{PP}/{rkey}")
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(b)
}

fn blob(cid: &str) -> Value {
    json!({"$type": "blob", "ref": {"$link": cid}, "mimeType": "image/jpeg", "size": 10})
}

fn images(cid: &str) -> Value {
    json!({"$type": "app.bsky.embed.images", "images": [{"image": blob(cid), "alt": ""}]})
}

fn quote_embed(target: &str) -> Value {
    json!({"$type": "app.bsky.embed.record", "record": {"uri": target, "cid": "bafyreiquotedcid"}})
}

/// A stored `postPrivate` block: `payload` encoded with laquna at `rkey`,
/// plus `extra` record fields.
fn encoded(rkey: &str, payload: &[u8], extra: Value) -> Vec<u8> {
    let enc = kryphocron::codec::laquna::encode_standalone(payload, DID, PP, rkey, 1_700_000_000)
        .expect("encode");
    let mut rec = json!({
        "$type": PP,
        "createdAt": "2026-01-01T00:00:00.000Z",
        "encodedContent": {"$bytes": b64(&enc.content)},
        "encodedContentCodec": enc.codec.as_str(),
        "encodedContentGeneration": enc.generation.as_ref().map(|g| g.as_str().to_owned()),
    });
    if let Value::Object(e) = extra {
        for (k, v) in e {
            rec[k] = v;
        }
    }
    encode_block(&value_from_json(&rec).unwrap()).unwrap()
}

fn content_payload(content: Value) -> Vec<u8> {
    let mut p = vec![CONTENT_FORM_MARKER];
    p.extend(serde_json::to_vec(&content).unwrap());
    p
}

async fn grant(pool: &PgPool, uri: &str, cid: &str) -> PrivateViewGrant {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let a = append_private_view(
        &mut tx,
        &NewPrivateView {
            moderator_did: "did:plc:moderator".into(),
            subject_uri: uri.into(),
            cid: cid.into(),
            basis: "record".into(),
            anchor_uri: None,
            relation: None,
            rationale: "reviewing a report".into(),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    PrivateViewGrant::from_committed(pool, a.id).await.unwrap()
}

async fn open(pool: &PgPool, rkey: &str, block: &[u8]) -> Result<Revealed, RevealError> {
    let u = uri(rkey);
    let g = grant(pool, &u, "bafycid").await;
    reveal(&g, &Registry::(), &u, "bafycid", block).await
}

#[sqlx::test]
async fn a_grant_needs_a_committed_row_and_covers_one_version(pool: PgPool) {
    let u = uri("3k1");
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let a = append_private_view(
        &mut tx,
        &NewPrivateView {
            moderator_did: "did:plc:m".into(),
            subject_uri: u.clone(),
            cid: "bafycid".into(),
            basis: "record".into(),
            anchor_uri: None,
            relation: None,
            rationale: "r".into(),
        },
    )
    .await
    .unwrap();
    // Not committed yet: no grant.
    assert!(matches!(
        PrivateViewGrant::from_committed(&pool, a.id).await,
        Err(GrantError::NoRow)
    ));
    tx.commit().await.unwrap();
    let g = PrivateViewGrant::from_committed(&pool, a.id).await.unwrap();
    assert_eq!(
        (g.subject_uri(), g.cid(), g.view_id()),
        (u.as_str(), "bafycid", a.id)
    );
    let block = encoded("3k1", b"hello", json!({}));
    let r = Registry::();
    assert_eq!(
        reveal(&g, &r, &u, "bafyother", &block).await.unwrap_err(),
        RevealError::WrongGrant
    );
    assert_eq!(
        reveal(&g, &r, &uri("3k2"), "bafycid", &block)
            .await
            .unwrap_err(),
        RevealError::WrongGrant
    );
    assert_eq!(
        reveal(&g, &r, &u, "bafycid", &block)
            .await
            .unwrap()
            .text
            .as_deref(),
        Some("hello")
    );
}

#[sqlx::test]
async fn text_form_passes_the_fields_through(pool: PgPool) {
    let rec = json!({"$type": PP, "createdAt": "2026-01-01T00:00:00.000Z", "text": "plain",
                     "facets": [{"features": []}], "embed": images(BLOB_A)});
    let block = encode_block(&value_from_json(&rec).unwrap()).unwrap();
    let r = open(&pool, "3k1", &block).await.unwrap();
    assert_eq!(r.form, Form::Text);
    assert_eq!(r.text.as_deref(), Some("plain"));
    assert_eq!(r.facets, Some(json!([{"features": []}])));
    assert_eq!(r.embed.unwrap()["$type"], "app.bsky.embed.images");
    assert_eq!(r.held_blobs, [BLOB_A]);
}

#[sqlx::test]
async fn a_text_form_payload_takes_facets_and_embed_from_the_record(pool: PgPool) {
    let block = encoded(
        "3k1",
        "encoded words".as_bytes(),
        json!({"facets": [{"features": []}], "embed": images(BLOB_A), "text": "record-level"}),
    );
    let r = open(&pool, "3k1", &block).await.unwrap();
    assert_eq!(r.form, Form::EncodedText);
    // Both text and encodedContent: treated as encoded; record text not shown.
    assert_eq!(r.text.as_deref(), Some("encoded words"));
    assert_eq!(r.facets, Some(json!([{"features": []}])));
    assert!(r.embed.is_some());
    assert!(!r.clear_mismatch, "a text-form payload is not compared");
}

#[sqlx::test]
async fn content_form_merges_per_field(pool: PgPool) {
    let payload = content_payload(json!({
        "text": "decoded",
        "facets": [{"features": [{"$type": "app.bsky.richtext.facet#mention", "did": "did:plc:m1"}]}],
        "embed": images(BLOB_B),
    }));
    let block = encoded(
        "3k1",
        &payload,
        json!({
            "embed": images(BLOB_A),
            "embedBlobs": [blob(BLOB_B)],
            "mentionDids": ["did:plc:m1"],
            "mediaKinds": ["image"],
        }),
    );
    let r = open(&pool, "3k1", &block).await.unwrap();
    assert_eq!(r.form, Form::EncodedContent);
    assert_eq!(r.text.as_deref(), Some("decoded"));
    // The payload's embed wins over the record-level one.
    assert_eq!(
        r.embed.as_ref().unwrap()["images"][0]["image"]["ref"]["$link"],
        BLOB_B
    );
    assert!(r.dropped.is_empty());
    assert!(!r.clear_mismatch, "asserted fields agree with the payload");
    // Held blobs: the record-level embed's too, hidden by the merge.
    let mut held = r.held_blobs.clone();
    held.sort();
    let mut want = vec![BLOB_A.to_owned(), BLOB_B.to_owned()];
    want.sort();
    assert_eq!(held, want);

    // A payload without embed shows the record's; a null key counts as absent.
    let payload = content_payload(json!({"text": "t", "embed": null}));
    let block = encoded("3k2", &payload, json!({"embed": images(BLOB_A)}));
    let r = open(&pool, "3k2", &block).await.unwrap();
    assert_eq!(
        r.embed.unwrap()["images"][0]["image"]["ref"]["$link"],
        BLOB_A
    );
    assert!(
        !r.clear_mismatch,
        "derived from the record-level embed on both sides"
    );
}

#[sqlx::test]
async fn a_wrong_typed_field_is_dropped_and_flagged(pool: PgPool) {
    let payload = content_payload(json!({"text": "still shown", "facets": {"not": "an array"}}));
    let block = encoded("3k1", &payload, json!({"facets": [{"features": []}]}));
    let r = open(&pool, "3k1", &block).await.unwrap();
    assert_eq!(r.text.as_deref(), Some("still shown"));
    assert_eq!(r.dropped, ["facets"]);
    assert_eq!(r.facets, None, "the record-level value does not stand in");
    // text not a string: the decode fails.
    let block = encoded("3k2", &content_payload(json!({"text": 5})), json!({}));
    assert_eq!(
        open(&pool, "3k2", &block).await.unwrap_err(),
        RevealError::BadPayload
    );
    let block = encoded("3k3", &[0xC3, 0x28], json!({}));
    assert_eq!(
        open(&pool, "3k3", &block).await.unwrap_err(),
        RevealError::BadPayload
    );
}

#[sqlx::test]
async fn clear_field_mismatch_is_flagged(pool: PgPool) {
    // The payload's embed hides a different record-level quote.
    let r_target = "at://did:plc:q/app.bsky.feed.post/1";
    let payload = content_payload(
        json!({"text": "t", "embed": quote_embed("at://did:plc:other/app.bsky.feed.post/9")}),
    );
    let block = encoded("3k1", &payload, json!({"embed": quote_embed(r_target)}));
    let r = open(&pool, "3k1", &block).await.unwrap();
    assert!(r.clear_mismatch);
    assert_eq!(
        r.quote_ref.as_deref(),
        Some(r_target),
        "accepted from the record-level embed"
    );
    assert_eq!(
        r.payload_quote.as_deref(),
        Some("at://did:plc:other/app.bsky.feed.post/9")
    );
    // A payload without embed and a record-level quote: no mismatch.
    let block = encoded(
        "3k2",
        &content_payload(json!({"text": "t"})),
        json!({"embed": quote_embed(r_target)}),
    );
    let r = open(&pool, "3k2", &block).await.unwrap();
    assert!(!r.clear_mismatch);
    assert_eq!(r.payload_quote, None);
    // A clear `quote` decides the accepted reference.
    let block = encoded(
        "3k3",
        &content_payload(json!({"text": "t", "embed": quote_embed(r_target)})),
        json!({"quote": {"uri": r_target, "cid": "bafyreiquotedcid"},
               "embed": quote_embed("at://did:plc:x/app.bsky.feed.post/2")}),
    );
    let r = open(&pool, "3k3", &block).await.unwrap();
    assert_eq!(r.quote_ref.as_deref(), Some(r_target));
    assert_eq!(
        r.payload_quote, None,
        "the payload quote is the accepted one"
    );
}

#[sqlx::test]
async fn codec_failures(pool: PgPool) {
    let good = kryphocron::codec::laquna::encode_standalone(b"x", DID, PP, "3k1", 1).unwrap();
    let rec = |codec: &str, content: &[u8], gen_: Value| {
        let v = json!({"$type": PP, "createdAt": "2026-01-01T00:00:00.000Z",
                       "encodedContent": {"$bytes": b64(content)},
                       "encodedContentCodec": codec, "encodedContentGeneration": gen_});
        encode_block(&value_from_json(&v).unwrap()).unwrap()
    };
    let r = open(&pool, "3k1", &rec("other/1.0", &good.content, json!("g1"))).await;
    assert_eq!(
        r.unwrap_err(),
        RevealError::CodecNotInstalled {
            codec: "other/1.0".into(),
            generation: Some("g1".into())
        }
    );
    let r = open(&pool, "3k1", &rec("bad codec!", &good.content, Value::Null)).await;
    assert_eq!(r.unwrap_err(), RevealError::MalformedCodecMetadata);
    let r = open(
        &pool,
        "3k1",
        &rec("laquna/0.2", &vec![0u8; MAX_ENCODED_LEN + 1], Value::Null),
    )
    .await;
    assert_eq!(r.unwrap_err(), RevealError::TooLong);
    // Encoded for another rkey: the context mismatch decodes as a failure.
    let r = open(&pool, "3k9", &rec("laquna/0.2", &good.content, Value::Null)).await;
    assert_eq!(r.unwrap_err(), RevealError::DecodeFailed);
    // Exactly the registry key: a near spelling is not installed.
    let r = open(
        &pool,
        "3k1",
        &rec("laquna/0.20", &good.content, Value::Null),
    )
    .await;
    assert!(matches!(
        r.unwrap_err(),
        RevealError::CodecNotInstalled { .. }
    ));
}

/// A test log capture for the current thread.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

#[sqlx::test]
async fn decode_output_never_reaches_a_log(pool: PgPool) {
    let cap = Capture::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(cap.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(sub);
    let payload = content_payload(json!({"text": MARKER, "facets": {"bad": MARKER}}));
    let block = encoded("3k1", &payload, json!({}));
    let r = open(&pool, "3k1", &block).await.unwrap();
    assert_eq!(
        r.text.as_deref(),
        Some(MARKER),
        "the positive control decodes"
    );
    tracing::info!(revealed = ?r, "after reveal");
    let err = open(&pool, "3k1", &encoded("3k2", MARKER.as_bytes(), json!({}))).await;
    tracing::info!(error = ?err, "a failed reveal");
    let log = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("after reveal"), "the capture works");
    assert!(!log.contains(MARKER), "{log}");
    assert!(!format!("{r:?}").contains(MARKER));
}

/// Module privacy: the grant's fields are private (the compiler enforces it
/// outside `decode`), and the lint `#[expect]` exists only here.
#[test]
fn the_boundary_is_this_module() {
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&root, &mut files);
    let decode_dir = root.join("decode");
    for f in files {
        if f.starts_with(&decode_dir) {
            continue;
        }
        let text = std::fs::read_to_string(&f).unwrap();
        for needle in [
            ["clippy::disallowed", "_methods"].concat(),
            ["clippy::disallowed", "_types"].concat(),
            ["PrivateViewGrant", " {"].concat(),
        ] {
            assert!(!text.contains(&needle), "{} has {needle}", f.display());
        }
    }
}
