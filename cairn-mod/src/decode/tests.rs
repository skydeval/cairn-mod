use std::path::Path;

use base64::Engine;
use serde_json::{Value, json};

use super::*;
use crate::model::record::{encode_block, value_from_json};

const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const PP: &str = "tools.kryphocron.feed.postPrivate";
const MARKER: &str = "zq-secret-marker-text";
const BLOB_A: &str = "bafkreidm3nz7peth3rjf7rjdon6fq7m7kxuoc2hmryiiofneyo2hjpofmi";
const BLOB_B: &str = "bafkreido2awc6jcm5uf25mu5i3msjqdegwnasof4wrvr2q66ven6jdhobe";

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

async fn open(rkey: &str, block: &[u8]) -> Result<Decoded, DecodeError> {
    decode(&Registry::standard(), &uri(rkey), block).await
}

#[tokio::test]
async fn text_form_passes_the_fields_through() {
    let rec = json!({"$type": PP, "createdAt": "2026-01-01T00:00:00.000Z", "text": "plain",
                     "facets": [{"features": []}], "embed": images(BLOB_A)});
    let block = encode_block(&value_from_json(&rec).unwrap()).unwrap();
    let r = open("3k1", &block).await.unwrap();
    assert_eq!(r.form, Form::Text);
    assert_eq!(r.text.as_deref(), Some("plain"));
    assert_eq!(r.facets, Some(json!([{"features": []}])));
    assert_eq!(r.embed.unwrap()["$type"], "app.bsky.embed.images");
    assert_eq!(r.held_blobs, [BLOB_A]);
}

#[tokio::test]
async fn a_text_form_payload_takes_facets_and_embed_from_the_record() {
    let block = encoded(
        "3k1",
        "encoded words".as_bytes(),
        json!({"facets": [{"features": []}], "embed": images(BLOB_A), "text": "record-level"}),
    );
    let r = open("3k1", &block).await.unwrap();
    assert_eq!(r.form, Form::EncodedText);
    // Both text and encodedContent: treated as encoded; record text not shown.
    assert_eq!(r.text.as_deref(), Some("encoded words"));
    assert_eq!(r.facets, Some(json!([{"features": []}])));
    assert!(r.embed.is_some());
    assert!(!r.clear_mismatch, "a text-form payload is not compared");
}

#[tokio::test]
async fn content_form_merges_per_field() {
    let payload = content_payload(json!({
        "text": "decoded",
        "facets": [{"features": [{"$type": "app.bsky.richtext.facet#mention", "did": "did:plc:mlzaaaaaaaaaaaaaaaaaaaaa"}]}],
        "embed": images(BLOB_B),
    }));
    let block = encoded(
        "3k1",
        &payload,
        json!({
            "embed": images(BLOB_A),
            "embedBlobs": [blob(BLOB_B)],
            "mentionDids": ["did:plc:mlzaaaaaaaaaaaaaaaaaaaaa"],
            "mediaKinds": ["image"],
        }),
    );
    let r = open("3k1", &block).await.unwrap();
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
    let r = open("3k2", &block).await.unwrap();
    assert_eq!(
        r.embed.unwrap()["images"][0]["image"]["ref"]["$link"],
        BLOB_A
    );
    assert!(
        !r.clear_mismatch,
        "derived from the record-level embed on both sides"
    );
}

#[tokio::test]
async fn a_wrong_typed_field_is_dropped_and_flagged() {
    let payload = content_payload(json!({"text": "still shown", "facets": {"not": "an array"}}));
    let block = encoded("3k1", &payload, json!({"facets": [{"features": []}]}));
    let r = open("3k1", &block).await.unwrap();
    assert_eq!(r.text.as_deref(), Some("still shown"));
    assert_eq!(r.dropped, ["facets"]);
    assert_eq!(r.facets, None, "the record-level value does not stand in");
    // text not a string: the decode fails.
    let block = encoded("3k2", &content_payload(json!({"text": 5})), json!({}));
    assert_eq!(
        open("3k2", &block).await.unwrap_err(),
        DecodeError::BadPayload
    );
    let block = encoded("3k3", &[0xC3, 0x28], json!({}));
    assert_eq!(
        open("3k3", &block).await.unwrap_err(),
        DecodeError::BadPayload
    );
}

#[tokio::test]
async fn clear_field_mismatch_is_flagged() {
    // The payload's embed hides a different record-level quote.
    let r_target = "at://did:plc:qzaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    let payload = content_payload(
        json!({"text": "t", "embed": quote_embed("at://did:plc:otherzaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/9")}),
    );
    let block = encoded("3k1", &payload, json!({"embed": quote_embed(r_target)}));
    let r = open("3k1", &block).await.unwrap();
    assert!(r.clear_mismatch);
    assert_eq!(
        r.quote_ref.as_deref(),
        Some(r_target),
        "accepted from the record-level embed"
    );
    assert_eq!(
        r.payload_quote.as_deref(),
        Some("at://did:plc:otherzaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/9")
    );
    // A payload without embed and a record-level quote: no mismatch.
    let block = encoded(
        "3k2",
        &content_payload(json!({"text": "t"})),
        json!({"embed": quote_embed(r_target)}),
    );
    let r = open("3k2", &block).await.unwrap();
    assert!(!r.clear_mismatch);
    assert_eq!(r.payload_quote, None);
    // A clear `quote` decides the accepted reference.
    let block = encoded(
        "3k3",
        &content_payload(json!({"text": "t", "embed": quote_embed(r_target)})),
        json!({"quote": {"uri": r_target, "cid": "bafyreiquotedcid"},
               "embed": quote_embed("at://did:plc:xzaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/2")}),
    );
    let r = open("3k3", &block).await.unwrap();
    assert_eq!(r.quote_ref.as_deref(), Some(r_target));
    assert_eq!(
        r.payload_quote, None,
        "the payload quote is the accepted one"
    );
}

#[tokio::test]
async fn codec_failures() {
    let good = kryphocron::codec::laquna::encode_standalone(b"x", DID, PP, "3k1", 1).unwrap();
    let rec = |codec: &str, content: &[u8], gen_: Value| {
        let v = json!({"$type": PP, "createdAt": "2026-01-01T00:00:00.000Z",
                       "encodedContent": {"$bytes": b64(content)},
                       "encodedContentCodec": codec, "encodedContentGeneration": gen_});
        encode_block(&value_from_json(&v).unwrap()).unwrap()
    };
    let r = open("3k1", &rec("other/1.0", &good.content, json!("g1"))).await;
    assert_eq!(
        r.unwrap_err(),
        DecodeError::CodecNotInstalled {
            codec: "other/1.0".into(),
            generation: Some("g1".into())
        }
    );
    let r = open("3k1", &rec("bad codec!", &good.content, Value::Null)).await;
    assert_eq!(r.unwrap_err(), DecodeError::MalformedCodecMetadata);
    let r = open(
        "3k1",
        &rec("laquna/0.2", &vec![0u8; MAX_ENCODED_LEN + 1], Value::Null),
    )
    .await;
    assert_eq!(r.unwrap_err(), DecodeError::TooLong);
    // Encoded for another rkey: the context mismatch decodes as a failure.
    let r = open("3k9", &rec("laquna/0.2", &good.content, Value::Null)).await;
    assert_eq!(r.unwrap_err(), DecodeError::DecodeFailed);
    // Exactly the registry key: a near spelling is not installed.
    let r = open("3k1", &rec("laquna/0.20", &good.content, Value::Null)).await;
    assert!(matches!(
        r.unwrap_err(),
        DecodeError::CodecNotInstalled { .. }
    ));
}

/// Damaged and random `encodedContent`: a member writes these bytes, and a
/// panic in the codec would end the process. Each is refused or decoded.
#[tokio::test]
async fn hostile_content_never_panics() {
    let rec = |content: &[u8]| {
        let v = json!({"$type": PP, "createdAt": "2026-01-01T00:00:00.000Z",
                       "encodedContent": {"$bytes": b64(content)},
                       "encodedContentCodec": "laquna/0.2"});
        encode_block(&value_from_json(&v).unwrap()).unwrap()
    };
    // xorshift, seeded: the same inputs at every run.
    let mut s = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    for payload in [
        b"x".to_vec(),
        content_payload(json!({"text": "words ".repeat(400), "embed": images(BLOB_A)})),
    ] {
        let good = kryphocron::codec::laquna::encode_standalone(&payload, DID, PP, "3k1", 1)
            .unwrap()
            .content;
        assert!(open("3k1", &rec(&good)).await.is_ok());
        for n in 0..good.len() {
            let _ = open("3k1", &rec(&good[..n])).await;
            for flip in [0x01, 0x80, 0xff] {
                let mut b = good.clone();
                b[n] ^= flip;
                let _ = open("3k1", &rec(&b)).await;
            }
        }
        for _ in 0..1000 {
            // A valid start, then noise of any length.
            let keep = usize::try_from(next() % 64).unwrap().min(good.len());
            let len = usize::try_from(next() % 300).unwrap();
            let mut b = good[..keep].to_vec();
            b.extend((0..len).map(|_| next().to_le_bytes()[0]));
            let _ = open("3k1", &rec(&b)).await;
        }
    }
}

use crate::testing::log_capture::Capture;

#[tokio::test]
async fn decode_output_never_reaches_a_log() {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::TRACE);
    let payload = content_payload(json!({"text": MARKER, "facets": {"bad": MARKER}}));
    let block = encoded("3k1", &payload, json!({}));
    let r = open("3k1", &block).await.unwrap();
    assert_eq!(
        r.text.as_deref(),
        Some(MARKER),
        "the positive control decodes"
    );
    tracing::info!(decoded = ?r, "after decode");
    let err = open("3k1", &encoded("3k2", MARKER.as_bytes(), json!({}))).await;
    tracing::info!(error = ?err, "a failed decode");
    let log = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("after decode"), "the capture works");
    assert!(!log.contains(MARKER), "{log}");
    assert!(!format!("{r:?}").contains(MARKER));
}

/// The lint `#[expect]` exists only here.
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
        ] {
            assert!(!text.contains(&needle), "{} has {needle}", f.display());
        }
    }
}
