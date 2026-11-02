//! Byte-exact parity of cairn's label encoding and signing with
//! `@atproto/crypto` + `@ipld/dag-cbor`, for every fixture in
//! `tests/fixtures/signature-corpus/`.
//!
//! A divergence means cairn's labels would not verify elsewhere in atproto.
//! Never "fix" this test by regenerating the fixtures: fix the encoder.

use std::fs;
use std::path::{Path, PathBuf};

use cairn_mod::auth::key::SigningKey;
use cairn_mod::model::labels::{Label, canonical_bytes, sign_label, verify_label};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/signature-corpus")
}

#[derive(serde::Deserialize)]
struct KeyMeta {
    #[serde(rename = "publicKeyMultibase")]
    public_key_multibase: String,
    #[serde(rename = "privateKeyHex")]
    private_key_hex: String,
}

fn load_key() -> (SigningKey, String) {
    let meta: KeyMeta =
        serde_json::from_str(&fs::read_to_string(fixture_dir().join("KEY.json")).unwrap()).unwrap();
    let bytes: [u8; 32] = hex::decode(&meta.private_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    (SigningKey::from_bytes(bytes), meta.public_key_multibase)
}

fn parse_fixture(path: &Path) -> Label {
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let o = v.as_object().unwrap();
    Label {
        ver: o["ver"].as_i64().unwrap(),
        src: o["src"].as_str().unwrap().to_owned(),
        uri: o["uri"].as_str().unwrap().to_owned(),
        cid: o.get("cid").and_then(|v| v.as_str()).map(String::from),
        val: o["val"].as_str().unwrap().to_owned(),
        neg: o.get("neg").and_then(|v| v.as_bool()).unwrap_or(false),
        cts: o["cts"].as_str().unwrap().to_owned(),
        exp: o.get("exp").and_then(|v| v.as_str()).map(String::from),
        sig: None,
    }
}

fn fixture_names() -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(fixture_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            (name.ends_with(".json") && name.starts_with(|c: char| c.is_ascii_digit()))
                .then(|| name.trim_end_matches(".json").to_owned())
        })
        .collect();
    names.sort();
    assert_eq!(names.len(), 10, "the corpus has ten fixtures: {names:?}");
    names
}

fn first_diff(a: &[u8], b: &[u8]) -> Option<String> {
    if a == b {
        return None;
    }
    let at = a.iter().zip(b).position(|(x, y)| x != y);
    Some(match at {
        Some(i) => format!(
            "differs at byte {i}: cairn {:02x}, reference {:02x}",
            a[i], b[i]
        ),
        None => format!("length: cairn {}, reference {}", a.len(), b.len()),
    })
}

#[test]
fn cbor_bytes_match_the_reference_for_every_fixture() {
    let dir = fixture_dir();
    for name in fixture_names() {
        let label = parse_fixture(&dir.join(format!("{name}.json")));
        let actual = canonical_bytes(&label).unwrap();
        let expected = fs::read(dir.join(format!("{name}.cbor"))).unwrap();
        if let Some(d) = first_diff(&actual, &expected) {
            panic!("{name}: CBOR parity failure: {d}");
        }
        let sha = fs::read_to_string(dir.join(format!("{name}.sha256"))).unwrap();
        assert_eq!(
            hex::encode(proto_blue::crypto::sha256(&actual)),
            sha.trim(),
            "{name}: digest"
        );
    }
}

#[test]
fn signatures_match_the_reference_for_every_fixture() {
    let (key, _) = load_key();
    let dir = fixture_dir();
    for name in fixture_names() {
        let label = parse_fixture(&dir.join(format!("{name}.json")));
        let actual = sign_label(&key, &label).unwrap();
        let expected = fs::read(dir.join(format!("{name}.sig"))).unwrap();
        if let Some(d) = first_diff(&actual, &expected) {
            panic!("{name}: signature parity failure: {d}");
        }
    }
}

#[test]
fn reference_signatures_verify_in_cairn() {
    let (key, multibase) = load_key();
    assert_eq!(
        key.public_multibase(),
        multibase,
        "KEY.json matches its key"
    );
    let dir = fixture_dir();
    for name in fixture_names() {
        let mut label = parse_fixture(&dir.join(format!("{name}.json")));
        label.sig = Some(
            fs::read(dir.join(format!("{name}.sig")))
                .unwrap()
                .try_into()
                .unwrap(),
        );
        verify_label(&multibase, &label).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}
