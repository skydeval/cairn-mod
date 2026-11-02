//! The per-frame CAR block index.
//!
//! A block is taken as the CAR section under its CID **whose bytes hash to
//! it**. [`CarIndex::new`] parses the CAR header's roots, then scans the
//! sections once, mapping each CID to the offsets of every section that
//! carries it; a section whose CID does not parse is skipped (it no longer
//! ends the search), and a truncated section length ends the scan (the rest
//! is unreadable). [`CarIndex::block`] hashes a CID's candidates in order and
//! takes the first that hashes to it, so a corrupt or unparseable section
//! placed first gains a relay nothing. Each section is hashed at most once
//! (memoized by offset), and a CID with no good section is remembered as
//! missing, so a frame repeating ops stays linear in its size; nothing is
//! hashed unless a lookup names it, so the whole CAR is never hashed.
//!
//! Only CIDv1 dag-cbor sha2-256 blocks can be found: a section is good when
//! `Cid::for_cbor` of its bytes equals the CID asked for.
//!
//! The verifier reads hostile CARs through this index, so it is held to the
//! verifier's panic-free rules.

#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]

use std::collections::{HashMap, HashSet};

use proto_blue::lex_cbor;
use proto_blue::lex_data::{Cid, LexValue};

fn read_varint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let mut out = 0u64;
    for shift in [0u32, 7, 14, 21, 28, 35, 42, 49, 56, 63] {
        let byte = *b.get(*pos)?;
        *pos = pos.checked_add(1)?;
        out |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(out);
        }
    }
    None
}

/// The length of the CIDv1 at the start of `section`, if its framing reads
/// (version, codec, multihash code, digest length, digest).
fn cid_len(section: &[u8]) -> Option<usize> {
    let mut p = 0usize;
    for _ in 0..3 {
        read_varint(section, &mut p)?;
    }
    let digest_len = usize::try_from(read_varint(section, &mut p)?).ok()?;
    let end = p.checked_add(digest_len)?;
    (end <= section.len()).then_some(end)
}

/// One frame's CAR, indexed.
#[derive(Debug)]
pub struct CarIndex<'a> {
    car: &'a [u8],
    roots: Vec<Cid>,
    /// CID → `(start, end)` of each section's block bytes, in CAR order.
    sections: HashMap<Cid, Vec<(usize, usize)>>,
    /// Block start → whether it hashed to its section's CID.
    hashed: HashMap<usize, bool>,
    /// CIDs with no good section.
    missing: HashSet<Cid>,
    /// How many sections were hashed (tests, metrics).
    hash_count: usize,
    /// How many bytes were hashed.
    hashed_bytes: usize,
}

impl<'a> CarIndex<'a> {
    /// Index `car`: parse its header's roots and scan its sections once.
    /// A CAR whose header cannot be read has no roots and no sections.
    pub fn new(car: &'a [u8]) -> Self {
        let mut index = Self {
            car,
            roots: Vec::new(),
            sections: HashMap::new(),
            hashed: HashMap::new(),
            missing: HashSet::new(),
            hash_count: 0,
            hashed_bytes: 0,
        };
        let mut pos = 0usize;
        let Some(header_len) = read_varint(car, &mut pos).and_then(|n| usize::try_from(n).ok())
        else {
            return index;
        };
        let Some(header_end) = pos.checked_add(header_len).filter(|e| *e <= car.len()) else {
            return index;
        };
        if let Some(header) = car.get(pos..header_end)
            && let Ok(LexValue::Map(m)) = lex_cbor::decode_lenient(header)
            && let Some(LexValue::Array(roots)) = m.get("roots")
        {
            index.roots = roots.iter().filter_map(|r| r.as_cid().cloned()).collect();
        }
        pos = header_end;
        while pos < car.len() {
            let Some(len) = read_varint(car, &mut pos).and_then(|n| usize::try_from(n).ok()) else {
                break;
            };
            let Some(end) = pos.checked_add(len).filter(|e| *e <= car.len()) else {
                break;
            };
            let Some(section) = car.get(pos..end) else {
                break;
            };
            if let Some(n) = cid_len(section)
                && let Some(cid_bytes) = section.get(..n)
                && let Ok(cid) = Cid::from_bytes(cid_bytes)
                && let Some(start) = pos.checked_add(n)
            {
                index.sections.entry(cid).or_default().push((start, end));
            }
            pos = end;
        }
        index
    }

    /// The CAR header's roots, in order (empty when unreadable).
    pub fn roots(&self) -> &[Cid] {
        &self.roots
    }

    /// The first root (a `#commit`'s or `#sync`'s commit CID).
    pub fn first_root(&self) -> Option<&Cid> {
        self.roots.first()
    }

    /// The block under `cid` whose bytes hash to it, as sent; `None` when no
    /// section carrying `cid` does.
    pub fn block(&mut self, cid: &Cid) -> Option<&'a [u8]> {
        if self.missing.contains(cid) {
            return None;
        }
        let candidates = self.sections.get(cid).cloned().unwrap_or_default();
        for (start, end) in candidates {
            let Some(bytes) = self.car.get(start..end) else {
                continue;
            };
            let good = match self.hashed.get(&start) {
                Some(g) => *g,
                None => {
                    self.hash_count = self.hash_count.saturating_add(1);
                    self.hashed_bytes = self.hashed_bytes.saturating_add(bytes.len());
                    let g = Cid::for_cbor(bytes) == *cid;
                    self.hashed.insert(start, g);
                    g
                }
            };
            if good {
                return Some(bytes);
            }
        }
        self.missing.insert(cid.clone());
        None
    }

    /// Whether any section (good or not) is filed under `cid`.
    pub fn carries(&self, cid: &Cid) -> bool {
        self.sections.contains_key(cid)
    }

    /// How many sections have been hashed.
    pub fn hash_count(&self) -> usize {
        self.hash_count
    }

    /// How many bytes have been hashed.
    pub fn hashed_bytes(&self) -> usize {
        self.hashed_bytes
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::relay::frame::car;

    fn block(n: i64) -> (Cid, Vec<u8>) {
        let v = LexValue::Map(BTreeMap::from([("n".to_owned(), LexValue::Integer(n))]));
        let b = lex_cbor::encode(&v).unwrap();
        (Cid::for_cbor(&b), b)
    }

    /// A raw section: `cid_bytes` then `body`.
    fn raw_section(cid_bytes: &[u8], body: &[u8], out: &mut Vec<u8>) {
        let mut len = (cid_bytes.len() + body.len()) as u64;
        loop {
            let byte = (len & 0x7f) as u8;
            len >>= 7;
            if len == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
        out.extend_from_slice(cid_bytes);
        out.extend_from_slice(body);
    }

    #[test]
    fn roots_are_parsed_and_a_good_block_is_found() {
        let (c1, b1) = block(1);
        let (c2, b2) = block(2);
        let bytes = car(
            &[c1.clone(), c2.clone()],
            &[(c1.clone(), b1.clone()), (c2.clone(), b2)],
        );
        let mut idx = CarIndex::new(&bytes);
        assert_eq!(idx.roots(), &[c1.clone(), c2]);
        assert_eq!(idx.first_root(), Some(&c1));
        assert_eq!(idx.block(&c1), Some(&b1[..]));
        assert_eq!(idx.hash_count(), 1, "only the block asked for is hashed");
        let (absent, _) = block(3);
        assert_eq!(idx.block(&absent), None);
    }

    /// : a corrupt duplicate and a section with an unparseable
    /// CID placed before the good one: the good one is used.
    #[test]
    fn a_corrupt_duplicate_and_an_unparseable_section_before_the_good_one_lose() {
        let (c, good) = block(7);
        let (_, other) = block(8);
        // Header + an unparseable-CID section + a corrupt copy under c + the
        // good copy.
        let mut bytes = car(std::slice::from_ref(&c), &[]);
        raw_section(
            &[0x01, 0x71, 0x12, 0x20, 0xaa],
            b"truncated digest",
            &mut bytes,
        );
        raw_section(&c.to_bytes(), &other, &mut bytes);
        raw_section(&c.to_bytes(), &good, &mut bytes);
        let mut idx = CarIndex::new(&bytes);
        assert_eq!(idx.block(&c), Some(&good[..]));
        assert_eq!(idx.hash_count(), 2, "the corrupt copy, then the good one");
        // The  lookup takes the first match, unhashed.
        assert_eq!(
            crate::relay::frame::find_block(&bytes, &c),
            None,
            " lookup gave up at the unparseable section"
        );
    }

    /// item 15j: a frame repeating one op on a corrupt node thousands
    /// of times hashes each section once; the whole CAR is never hashed.
    #[test]
    fn repeated_lookups_hash_each_section_once_and_never_the_whole_car() {
        let (c, _) = block(9);
        let (_, corrupt) = block(10);
        let (filler_cid, filler) = block(11);
        let big = vec![0u8; 100_000];
        let mut bytes = car(std::slice::from_ref(&c), &[(filler_cid, filler)]);
        raw_section(&c.to_bytes(), &corrupt, &mut bytes);
        raw_section(&Cid::for_cbor(&big).to_bytes(), &big, &mut bytes);
        let mut idx = CarIndex::new(&bytes);
        for _ in 0..5_000 {
            assert_eq!(idx.block(&c), None);
        }
        assert_eq!(idx.hash_count(), 1);
        assert_eq!(idx.hashed_bytes(), corrupt.len());
        assert!(idx.hashed_bytes() < bytes.len() / 100);
    }

    #[test]
    fn a_truncated_section_ends_the_scan_and_a_bad_header_gives_nothing() {
        let (c1, b1) = block(1);
        let (c2, b2) = block(2);
        let mut bytes = car(std::slice::from_ref(&c1), &[(c1.clone(), b1.clone())]);
        // A section claiming more bytes than remain, then a good one.
        bytes.extend_from_slice(&[0xff, 0x0f]);
        raw_section(&c2.to_bytes(), &b2, &mut bytes);
        let mut idx = CarIndex::new(&bytes);
        assert_eq!(idx.block(&c1), Some(&b1[..]));
        assert_eq!(idx.block(&c2), None, "unreadable past the truncation");

        let mut idx = CarIndex::new(&[0xff]);
        assert!(idx.roots().is_empty());
        assert_eq!(idx.block(&c1), None);
    }
}
