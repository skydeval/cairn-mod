//! The posts a record names: what it replies to and what it quotes, read only
//! from record values cairn holds, never from a request.
//!
//! Every reader here takes a stored version's ATProto JSON and returns a
//! URI or a yes/no; none logs or returns other content. The record-level
//! `embed`'s quoted URI is the one part of a gated field used without a
//! decode: only that URI.

use serde_json::Value;

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for k in path {
        cur = cur.get(k)?;
    }
    cur.as_str()
}

/// `reply.parent.uri`.
pub fn reply_parent(v: &Value) -> Option<&str> {
    str_at(v, &["reply", "parent", "uri"])
}

/// The record URI a record-level `embed` quotes (`embedRecord`, or
/// `embedRecordWithMedia`'s `record`), whatever the record's shape.
pub fn embed_quote(embed: Option<&Value>) -> Option<String> {
    let q = kryphocron::post_content::derive_clear_fields(None, embed).quote?;
    q.get("uri")?.as_str().map(str::to_owned)
}

/// Whether the version carries a clear `quote` (present and non-null; it
/// then decides alone, even when it yields no URI).
pub fn has_clear_quote(v: &Value) -> bool {
    v.get("quote").is_some_and(|q| !q.is_null())
}

/// The clear `quote`'s URI.
pub fn clear_quote(v: &Value) -> Option<&str> {
    v.get("quote")
        .and_then(|q| q.get("uri"))
        .and_then(Value::as_str)
}

/// The version's **quote reference**: its clear `quote` when present
/// and non-null, else the record URI of its record-level `embed`. The second
/// return is whether it came from the record-level `embed` (a gated field).
pub fn quote_reference(v: &Value) -> (Option<String>, bool) {
    if has_clear_quote(v) {
        (clear_quote(v).map(str::to_owned), false)
    } else {
        (embed_quote(v.get("embed").filter(|e| !e.is_null())), true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const R: &str = "at://did:plc:xzaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/r";

    fn embed_record(uri: &str) -> Value {
        json!({"$type": "app.bsky.embed.record", "record": {"uri": uri, "cid": "bafyreiquoted"}})
    }

    #[test]
    fn the_clear_quote_decides_alone() {
        let v = json!({"quote": {"uri": R, "cid": "c"}, "embed": embed_record("at://other")});
        assert_eq!(quote_reference(&v), (Some(R.to_owned()), false));
        // Present but of the wrong type: it still decides, with no URI.
        let v = json!({"quote": 5, "embed": embed_record(R)});
        assert_eq!(quote_reference(&v), (None, false));
        // Null counts as absent: the embed's record URI is the reference.
        let v = json!({"quote": null, "embed": embed_record(R)});
        assert_eq!(quote_reference(&v), (Some(R.to_owned()), true));
    }

    #[test]
    fn record_with_media_quotes_its_record() {
        let v = json!({"embed": {"$type": "app.bsky.embed.recordWithMedia",
            "record": embed_record(R),
            "media": {"$type": "app.bsky.embed.images", "images": []}}});
        assert_eq!(quote_reference(&v).0.as_deref(), Some(R));
        assert_eq!(quote_reference(&json!({})), (None, true));
    }

    #[test]
    fn a_replys_parent_is_read() {
        let v = json!({"reply": {"parent": {"uri": "p", "cid": "c"}, "root": {"uri": "r", "cid": "c"}}});
        assert_eq!(reply_parent(&v), Some("p"));
    }
}
