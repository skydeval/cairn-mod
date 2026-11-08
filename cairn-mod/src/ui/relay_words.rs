//! The words the subject screen uses for relay verification (relay
//! verification,;,).
//!
//! Times beside verified claims are the signed rev's TID time, labelled as
//! the author's clock; frame times stay labelled as the relay's (frame time)
//! or cairn's (received). No text here carries record content: only CIDs,
//! revs, classes and times.

use chrono::{DateTime, SecondsFormat, Utc};

use crate::relay::chain::tid_time;

fn at(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// "(author's clock: T)" for a signed rev, or empty when it is no TID.
pub fn author_clock(rev: &str) -> String {
    tid_time(rev).map_or_else(String::new, |t| format!(" (author's clock: {})", at(t)))
}

/// A stored-unverified class's reason, in words (the versions list).
pub fn unverified_reason(reason: &str) -> &'static str {
    match reason {
        "identity_unavailable" => "cairn could not resolve the author's identity",
        "no_key" => "the author's identity names no signing key",
        "unsupported_key" => "the author's key type is not supported",
        "not_checked" => "captured before verification existed",
        _ => "",
    }
}

/// The versions list's marker for a version's `commit_proof`: "In the
/// author's signed repo at rev R (author's clock: T)", or "Unverified relay
/// copy" with the reason in words; empty for a version no relay frame
/// carried.
pub fn version_marker(proof: Option<&str>, reason: Option<&str>, rev: Option<&str>) -> String {
    match proof {
        Some("verified") => {
            let rev = rev.unwrap_or_default();
            format!(
                "In the author's signed repo at rev {rev}{}",
                author_clock(rev)
            )
        }
        Some("unverified") => {
            let words = reason.map(unverified_reason).unwrap_or_default();
            if words.is_empty() {
                "Unverified relay copy".to_owned()
            } else {
                format!("Unverified relay copy ({words})")
            }
        }
        _ => String::new(),
    }
}

/// A refused class in words (the hosting log's "rejected: …").
pub fn refused_words(class: &str) -> &'static str {
    match class {
        "bad_signature" => {
            "did not verify against the author's current key (forged, or signed before a key change)"
        }
        "commit_missing" => "the frame does not carry its commit",
        "commit_invalid" => "the commit is malformed",
        "frame_mismatch" => "the frame does not match its signed commit",
        "mst_mismatch" => "the author's signed tree holds something else at this path",
        "mst_incomplete" => "the frame does not carry the signed tree's path",
        "mst_invalid" => "the author's signed tree is malformed",
        "deferred_cap" => "over cairn's verification limits",
        _ => "not verified",
    }
}

/// What one hosting-log record or sync row carries for its wording.
#[derive(Debug, Clone, Default)]
pub struct HostingRecord<'a> {
    /// `record` or `sync`.
    pub kind: &'a str,
    /// `create`, `update` or `delete` (record rows).
    pub op: Option<&'a str>,
    /// The op's CID.
    pub cid: &'a str,
    /// The frame's rev.
    pub rev: &'a str,
    /// The row's class (`None`: none recorded).
    pub verification: Option<&'a str>,
    /// For a verified row: `newer` or `older`.
    pub signed_state: Option<&'a str>,
    /// For a verified row: its signed rev.
    pub signed_rev: Option<&'a str>,
    /// For a verified create or update: its content is held.
    pub content_held: Option<bool>,
    /// The `(uri, cid)` is stored.
    pub held: bool,
    /// The relay that last delivered or proved it.
    pub relay: &'a str,
    /// The frame's time, labelled ("… (frame time)" / "… (received)").
    pub time: &'a str,
}

/// A hosting-log record or sync row, worded by its class.
pub fn hosting_record(r: &HostingRecord<'_>) -> String {
    let class = r.verification.unwrap_or_default();
    let via = if r.relay.is_empty() {
        String::new()
    } else {
        format!(" · via {}", r.relay)
    };
    let refused = crate::relay::verify::Class::parse(class).is_some_and(|c| c.refused());
    if r.kind == "sync" {
        let tail = match class {
            "verified" => " (in the author's signed repo)".to_owned(),
            "unchecked" => {
                " (signature not checked (no current copy of the author's identity))".to_owned()
            }
            "pending" => " (checking the signature)".to_owned(),
            c if refused => format!(" (rejected: {}; content not kept)", refused_words(c)),
            _ => String::new(),
        };
        return format!("repo sync at {}, rev {}{tail}{via}", r.time, r.rev);
    }
    let delete = r.op == Some("delete");
    if class == "verified" {
        let rev = r.signed_rev.unwrap_or(r.rev);
        let mut s = if delete {
            format!("rev {rev}: no record at this path in the author's signed repo")
        } else {
            format!(
                "rev {rev}: CID {} present in the author's signed repo",
                r.cid
            )
        };
        s.push_str(&author_clock(rev));
        if r.signed_state != Some("newer") {
            s.push_str("; older than state already seen");
        }
        if !delete && r.content_held == Some(false) {
            s.push_str("; content not carried by the relay");
        }
        return format!("{s}{via}");
    }
    //  wording for every other class, with its class beside it.
    let base = if delete {
        format!("relay reports a delete at {}", r.time)
    } else if r.held && !refused {
        format!("version {} at {}", r.cid, r.time)
    } else if refused {
        format!("edited at {}, CID {}", r.time, r.cid)
    } else {
        format!("edited at {}, CID {}, content not captured", r.time, r.cid)
    };
    let tail = match class {
        "pending" => " (checking the signature)".to_owned(),
        "not_checked" => " (unverified: recorded before verification existed)".to_owned(),
        c @ ("identity_unavailable" | "no_key" | "unsupported_key") => {
            format!(" (unverified: {})", unverified_reason(c))
        }
        c if refused => format!(" (rejected: {}; content not kept)", refused_words(c)),
        _ => " (unverified)".to_owned(),
    };
    format!("{base}{tail}{via}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record<'a>(op: &'a str, class: Option<&'a str>) -> HostingRecord<'a> {
        HostingRecord {
            kind: "record",
            op: Some(op),
            cid: "bafyop",
            rev: "3kaaaaaaaaa22",
            verification: class,
            relay: "wss://relay.example",
            time: "2026-01-02T03:04:05Z (frame time)",
            ..HostingRecord::default()
        }
    }

    #[test]
    fn every_class_row_reads_as_section_10_says() {
        let rev = "3l7uvhpx6ny22";
        let clock = author_clock(rev);
        assert!(clock.starts_with(" (author's clock: 20"), "{clock}");
        let verified = |op, state, held| HostingRecord {
            signed_state: Some(state),
            signed_rev: Some(rev),
            content_held: held,
            ..record(op, Some("verified"))
        };
        let via = " · via wss://relay.example";
        assert_eq!(
            hosting_record(&verified("update", "newer", Some(true))),
            format!("rev {rev}: CID bafyop present in the author's signed repo{clock}{via}")
        );
        assert_eq!(
            hosting_record(&verified("delete", "newer", None)),
            format!("rev {rev}: no record at this path in the author's signed repo{clock}{via}")
        );
        assert_eq!(
            hosting_record(&verified("update", "older", Some(true))),
            format!(
                "rev {rev}: CID bafyop present in the author's signed repo{clock}; older than \
                 state already seen{via}"
            )
        );
        assert_eq!(
            hosting_record(&verified("create", "newer", Some(false))),
            format!(
                "rev {rev}: CID bafyop present in the author's signed repo{clock}; content not \
                 carried by the relay{via}"
            )
        );
        let t = "2026-01-02T03:04:05Z (frame time)";
        assert_eq!(
            hosting_record(&HostingRecord {
                held: true,
                ..record("update", Some("no_key"))
            }),
            format!(
                "version bafyop at {t} (unverified: the author's identity names no signing \
                 key){via}"
            )
        );
        assert_eq!(
            hosting_record(&record("delete", Some("not_checked"))),
            format!(
                "relay reports a delete at {t} (unverified: recorded before verification \
                 existed){via}"
            )
        );
        assert_eq!(
            hosting_record(&record("update", Some("pending"))),
            format!(
                "edited at {t}, CID bafyop, content not captured (checking the signature){via}"
            )
        );
        assert_eq!(
            hosting_record(&record("update", Some("bad_signature"))),
            format!(
                "edited at {t}, CID bafyop (rejected: did not verify against the author's \
                 current key (forged, or signed before a key change); content not kept){via}"
            )
        );
        for c in [
            "commit_missing",
            "commit_invalid",
            "frame_mismatch",
            "mst_mismatch",
            "mst_incomplete",
            "mst_invalid",
            "deferred_cap",
        ] {
            let line = hosting_record(&record("update", Some(c)));
            assert!(
                line.contains(&format!(
                    "(rejected: {}; content not kept)",
                    refused_words(c)
                )),
                "{line}"
            );
            assert_ne!(refused_words(c), "not verified", "{c} has its words");
        }
        let sync = HostingRecord {
            kind: "sync",
            op: None,
            ..record("update", Some("unchecked"))
        };
        assert_eq!(
            hosting_record(&sync),
            format!(
                "repo sync at {t}, rev 3kaaaaaaaaa22 (signature not checked (no current copy of \
                 the author's identity)){via}"
            )
        );
    }

    #[test]
    fn version_markers_name_the_rev_or_the_reason() {
        let rev = "3l7uvhpx6ny22";
        assert_eq!(
            version_marker(Some("verified"), None, Some(rev)),
            format!(
                "In the author's signed repo at rev {rev}{}",
                author_clock(rev)
            )
        );
        for (reason, words) in [
            (
                "identity_unavailable",
                "cairn could not resolve the author's identity",
            ),
            ("no_key", "the author's identity names no signing key"),
            ("unsupported_key", "the author's key type is not supported"),
            ("not_checked", "captured before verification existed"),
        ] {
            assert_eq!(
                version_marker(Some("unverified"), Some(reason), None),
                format!("Unverified relay copy ({words})")
            );
        }
        assert_eq!(version_marker(None, None, None), "");
    }
}
