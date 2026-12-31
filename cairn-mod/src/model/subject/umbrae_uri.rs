//! Umbrae URIs: the one parser and formatter cairn uses for them, in every
//! build (the `umbrae` feature is not needed).
//!
//! ```text
//! Group:  at:space/{ownerDid}/{groupType}/{key}
//! Record: at:space/{ownerDid}/{groupType}/{key}/{authorDid}/{collection}/{rkey}
//! ```
//!
//! **Strict.** [`UmbraeRef::parse`] and [`UmbraeRecordUri::parse`] take only
//! that form: the prefix exactly `at:space/` (lowercase), exactly 3 or 6
//! segments, no empty segment and no trailing slash, the two DID fields
//! DIDs (never handles), the group type and collection NSIDs, the key and
//! rkey record keys of at most 512 bytes. A `?` or `#` is
//! [`UriError::QueryOrFragment`]; whitespace or a non-ASCII byte is
//! [`UriError::BadShape`]. The old `at://{ownerDid}/space/...` form is
//! [`UriError::LegacyForm`]. Formatting writes only the new form. These are
//! Umbrae's own rules (`umbrae_core::uri`), which a build with the feature
//! tests against.
//!
//! **The old form.** The old form no longer parses, but it keeps turning up:
//! a PDS never rewrites URIs inside record values, and cairn's signed and
//! chained rows keep the text they were written with. Two functions read it,
//! and nothing else does:
//!
//! - [`upgrade_legacy`]: an old-form URI's new form. For cairn's own stored
//!   values (rows that may not be rewritten, and record values), which stay
//!   old forever, so it stays.
//! - [`accept_legacy_input`]: the same, for URIs arriving from outside (a
//!   report, a prism answer), which may still carry the old form.
//!
//! **The family test.** [`is_umbrae_uri`] and [`contains_umbrae_uri`] match
//! the new form in any case and the old form too, so neither is ever taken
//! for a public subject or let into public text. [`family_sql`] is the same
//! test in SQL.

use std::borrow::Cow;
use std::fmt;

/// The fixed prefix of every Umbrae URI.
pub const PREFIX: &str = "at:space/";
const SCHEME_MARKER: &str = "at:space";
const LEGACY_PREFIX: &str = "at://";
const LEGACY_MARKER: &str = "space";

/// Why a string is not a valid Umbrae URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UriError {
    /// Does not start with `at:space/`.
    NotUmbraeUri,
    /// The old `at://{did}/space/...` form.
    LegacyForm,
    /// Wrong segment count, an empty segment, a trailing slash, whitespace
    /// or a non-ASCII byte.
    BadShape,
    /// A query or fragment.
    QueryOrFragment,
    /// The owner is not a DID.
    InvalidAuthority,
    /// The group type is not an NSID.
    InvalidGroupType,
    /// The group key is not a record key.
    InvalidKey,
    /// The author is not a DID.
    InvalidAuthor,
    /// The collection is not an NSID.
    InvalidCollection,
    /// The record key is not a record key.
    InvalidRkey,
}

/// A reference to an Umbrae group: `(owner, type, key)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UmbraeRef {
    authority: String,
    group_type: String,
    key: String,
}

/// A record in an Umbrae group.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UmbraeRecordUri {
    group: UmbraeRef,
    author: String,
    collection: String,
    rkey: String,
}

impl UmbraeRef {
    /// From checked components.
    ///
    /// # Errors
    ///
    /// The first component that fails its syntax.
    pub fn new(authority: &str, group_type: &str, key: &str) -> Result<Self, UriError> {
        if !is_valid_did(authority) {
            return Err(UriError::InvalidAuthority);
        }
        if !is_valid_nsid(group_type) {
            return Err(UriError::InvalidGroupType);
        }
        if !is_valid_record_key(key) {
            return Err(UriError::InvalidKey);
        }
        Ok(Self {
            authority: authority.to_owned(),
            group_type: group_type.to_owned(),
            key: key.to_owned(),
        })
    }

    /// The 3-segment `at:space/` form only.
    ///
    /// # Errors
    ///
    /// Why it is not one.
    pub fn parse(input: &str) -> Result<Self, UriError> {
        match parse_segments(input)? {
            Parsed::Group(g) => Ok(g),
            Parsed::Record(_) => Err(UriError::BadShape),
        }
    }

    /// The old 3-segment form only, for stored values.
    ///
    /// # Errors
    ///
    /// Why it is not one.
    pub fn parse_legacy(input: &str) -> Result<Self, UriError> {
        match parse_legacy_segments(input)? {
            Parsed::Group(g) => Ok(g),
            Parsed::Record(_) => Err(UriError::BadShape),
        }
    }

    /// The owner's DID.
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// The group type.
    pub fn group_type(&self) -> &str {
        &self.group_type
    }

    /// The group key.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The old spelling, for matching rows written with it (never written).
    pub fn legacy_spelling(&self) -> String {
        format!(
            "{LEGACY_PREFIX}{}/{LEGACY_MARKER}/{}/{}",
            self.authority, self.group_type, self.key
        )
    }
}

impl fmt::Display for UmbraeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{PREFIX}{}/{}/{}",
            self.authority, self.group_type, self.key
        )
    }
}

impl UmbraeRecordUri {
    /// From a group and checked components.
    ///
    /// # Errors
    ///
    /// The first component that fails its syntax.
    pub fn new(
        group: UmbraeRef,
        author: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<Self, UriError> {
        if !is_valid_did(author) {
            return Err(UriError::InvalidAuthor);
        }
        if !is_valid_nsid(collection) {
            return Err(UriError::InvalidCollection);
        }
        if !is_valid_record_key(rkey) {
            return Err(UriError::InvalidRkey);
        }
        Ok(Self {
            group,
            author: author.to_owned(),
            collection: collection.to_owned(),
            rkey: rkey.to_owned(),
        })
    }

    /// The 6-segment `at:space/` form only.
    ///
    /// # Errors
    ///
    /// Why it is not one.
    pub fn parse(input: &str) -> Result<Self, UriError> {
        match parse_segments(input)? {
            Parsed::Record(r) => Ok(r),
            Parsed::Group(_) => Err(UriError::BadShape),
        }
    }

    /// The old 6-segment form only, for stored values.
    ///
    /// # Errors
    ///
    /// Why it is not one.
    pub fn parse_legacy(input: &str) -> Result<Self, UriError> {
        match parse_legacy_segments(input)? {
            Parsed::Record(r) => Ok(r),
            Parsed::Group(_) => Err(UriError::BadShape),
        }
    }

    /// The group.
    pub fn group(&self) -> &UmbraeRef {
        &self.group
    }

    /// The author's DID.
    pub fn author(&self) -> &str {
        &self.author
    }

    /// The collection.
    pub fn collection(&self) -> &str {
        &self.collection
    }

    /// The record key.
    pub fn rkey(&self) -> &str {
        &self.rkey
    }

    /// The old spelling, for matching rows written with it (never written).
    pub fn legacy_spelling(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            self.group.legacy_spelling(),
            self.author,
            self.collection,
            self.rkey
        )
    }
}

impl fmt::Display for UmbraeRecordUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}/{}/{}",
            self.group, self.author, self.collection, self.rkey
        )
    }
}

/// The new form of a valid old-form group or record URI; `None` for
/// anything else (a new-form URI included). For cairn's own stored values,
/// which keep the old form for good.
pub fn upgrade_legacy(input: &str) -> Option<String> {
    match parse_legacy_segments(input).ok()? {
        Parsed::Group(g) => Some(g.to_string()),
        Parsed::Record(r) => Some(r.to_string()),
    }
}

/// A URI arriving from outside cairn, with an old-form Umbrae URI taken as
/// its new form. Anything else is returned as it came.
pub fn accept_legacy_input(input: &str) -> Cow<'_, str> {
    match upgrade_legacy(input) {
        Some(new) => Cow::Owned(new),
        None => Cow::Borrowed(input),
    }
}

/// `input` with an old-form Umbrae URI in its new form, for a value cairn
/// stored itself ([`upgrade_legacy`]); anything else as it is.
pub fn normalize_stored(input: &str) -> Cow<'_, str> {
    match upgrade_legacy(input) {
        Some(new) => Cow::Owned(new),
        None => Cow::Borrowed(input),
    }
}

/// Whether `input` is in the Umbrae URI family: it starts with `at:space`
/// in any case (as a whole word), or has the old `at://{authority}/space`
/// shape. Says nothing about validity: a malformed one still counts.
pub fn is_umbrae_uri(input: &str) -> bool {
    let b = input.as_bytes();
    let new = b.len() >= SCHEME_MARKER.len()
        && b[..SCHEME_MARKER.len()].eq_ignore_ascii_case(SCHEME_MARKER.as_bytes())
        && marker_ends(&b[SCHEME_MARKER.len()..]);
    new || is_legacy_umbrae_uri(input)
}

/// Whether `input` has the old `at://{authority}/space` shape.
pub fn is_legacy_umbrae_uri(input: &str) -> bool {
    let Some(rest) = input.strip_prefix(LEGACY_PREFIX) else {
        return false;
    };
    let Some((_, path)) = rest.split_once('/') else {
        return false;
    };
    path == LEGACY_MARKER || path.starts_with("space/")
}

/// Whether an Umbrae URI in either form appears anywhere in `text`. Errs
/// towards yes.
pub fn contains_umbrae_uri(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let new = lower
        .match_indices(SCHEME_MARKER)
        .any(|(i, _)| marker_ends(&lower.as_bytes()[i + SCHEME_MARKER.len()..]));
    new || contains_legacy(text)
}

fn contains_legacy(text: &str) -> bool {
    text.match_indices(LEGACY_PREFIX).any(|(i, _)| {
        let rest = &text[i + LEGACY_PREFIX.len()..];
        let Some(slash) = rest.find('/') else {
            return false;
        };
        if rest[..slash].contains(char::is_whitespace) {
            return false;
        }
        let Some(after) = rest[slash + 1..].strip_prefix(LEGACY_MARKER) else {
            return false;
        };
        marker_ends(after.as_bytes())
    })
}

/// Whether the bytes after a `space` marker end it as a whole word.
fn marker_ends(after: &[u8]) -> bool {
    let nsid_char = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'_';
    match after.first() {
        None => true,
        Some(&c) if nsid_char(c) => false,
        Some(b'.') => !after.get(1).is_some_and(|&c| nsid_char(c)),
        Some(_) => true,
    }
}

/// [`is_umbrae_uri`] in SQL, on `column` (a column name or
/// `alias.column`).
pub fn family_sql(column: &str) -> String {
    format!(
        "({column} ~ '^[Aa][Tt]:[Ss][Pp][Aa][Cc][Ee]($|[^A-Za-z0-9_.-]|[.]($|[^A-Za-z0-9_-]))' \
         OR ({column} LIKE 'at://%' AND split_part({column}, '/', 4) = 'space'))"
    )
}

/// [`is_legacy_umbrae_uri`] in SQL, on `column`.
pub fn legacy_sql(column: &str) -> String {
    format!("({column} LIKE 'at://%' AND split_part({column}, '/', 4) = 'space')")
}

enum Parsed {
    Group(UmbraeRef),
    Record(UmbraeRecordUri),
}

fn check_chars(input: &str) -> Result<(), UriError> {
    if input.contains(['?', '#']) {
        return Err(UriError::QueryOrFragment);
    }
    if input
        .bytes()
        .any(|b| b.is_ascii_whitespace() || !b.is_ascii())
    {
        return Err(UriError::BadShape);
    }
    Ok(())
}

fn build(segs: &[&str]) -> Result<Parsed, UriError> {
    if segs.iter().any(|s| s.is_empty()) {
        return Err(UriError::BadShape);
    }
    match segs {
        [a, t, k] => Ok(Parsed::Group(UmbraeRef::new(a, t, k)?)),
        [a, t, k, author, c, r] => {
            let group = UmbraeRef::new(a, t, k)?;
            Ok(Parsed::Record(UmbraeRecordUri::new(group, author, c, r)?))
        }
        _ => Err(UriError::BadShape),
    }
}

fn parse_segments(input: &str) -> Result<Parsed, UriError> {
    let Some(rest) = input.strip_prefix(PREFIX) else {
        if is_legacy_umbrae_uri(input) {
            return Err(UriError::LegacyForm);
        }
        return Err(UriError::NotUmbraeUri);
    };
    check_chars(input)?;
    let segs: Vec<&str> = rest.split('/').collect();
    build(&segs)
}

fn parse_legacy_segments(input: &str) -> Result<Parsed, UriError> {
    if !is_legacy_umbrae_uri(input) {
        return Err(UriError::NotUmbraeUri);
    }
    check_chars(input)?;
    let segs: Vec<&str> = input[LEGACY_PREFIX.len()..].split('/').collect();
    // segs[1] is the `space` marker, checked by is_legacy_umbrae_uri.
    let mut rest = vec![segs[0]];
    rest.extend_from_slice(&segs[2..]);
    build(&rest)
}

/// The Umbrae a record's URI is in: its owner, group type and group key, in
/// either form, or `None` for another shape.
fn umbrae_of(uri: &str) -> Option<[&str; 3]> {
    if let Some(rest) = uri.strip_prefix(PREFIX) {
        let segs: Vec<&str> = rest.split('/').collect();
        return match segs.as_slice() {
            [owner, kind, key, _, _, _] => Some([*owner, *kind, *key]),
            _ => None,
        };
    }
    let segs: Vec<&str> = uri.strip_prefix(LEGACY_PREFIX)?.split('/').collect();
    match segs.as_slice() {
        [owner, "space", kind, key, _, _, _] => Some([*owner, *kind, *key]),
        _ => None,
    }
}

/// Whether two Umbrae records are in one Umbrae, or in two members' Umbrae
/// of one community (the same type and community key, each member writing in
/// their own). Which community a key is, prism checks before it serves
/// either.
pub fn same_umbrae(a: &str, b: &str) -> bool {
    match (umbrae_of(a), umbrae_of(b)) {
        (Some(a), Some(b)) => a == b || (a[1] == b[1] && a[2] == b[2] && is_community_key(a[2])),
        _ => false,
    }
}

/// Whether `key` has the shape of an Umbrae community key: `c-` and 32
/// characters of `[a-z2-7]` (Umbrae's `is_community_skey`). Each member
/// keeps their records for a community in their own Umbrae under it, so two
/// owners' Umbrae with the same type and such a key are one community's.
/// Which community it is takes the community's app, which checks it.
pub fn is_community_key(key: &str) -> bool {
    key.strip_prefix("c-").is_some_and(|rest| {
        rest.len() == 32
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    })
}

/// atproto DID syntax: `did:{method}:{id}`, at most 2048 bytes.
pub fn is_valid_did(s: &str) -> bool {
    if s.len() > 2048 {
        return false;
    }
    let Some(rest) = s.strip_prefix("did:") else {
        return false;
    };
    let Some((method, id)) = rest.split_once(':') else {
        return false;
    };
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_lowercase()) || id.is_empty() {
        return false;
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'%' | b'-'))
    {
        return false;
    }
    !matches!(id.as_bytes().last(), Some(b':' | b'%'))
}

/// atproto NSID syntax: a reversed domain authority and a name segment.
pub fn is_valid_nsid(s: &str) -> bool {
    if s.len() > 317 || !s.is_ascii() {
        return false;
    }
    let segs: Vec<&str> = s.split('.').collect();
    let Some((name, domain)) = segs.split_last() else {
        return false;
    };
    if segs.len() < 3 {
        return false;
    }
    for (i, seg) in domain.iter().enumerate() {
        let b = seg.as_bytes();
        let (Some(first), Some(last)) = (b.first(), b.last()) else {
            return false;
        };
        if b.len() > 63
            || !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
            || *first == b'-'
            || *last == b'-'
            || (i == 0 && first.is_ascii_digit())
        {
            return false;
        }
    }
    let n = name.as_bytes();
    n.first().is_some_and(u8::is_ascii_alphabetic)
        && n.len() <= 63
        && n.iter().all(u8::is_ascii_alphanumeric)
}

/// atproto record-key syntax: 1 to 512 bytes of `A-Za-z0-9 . - _ : ~`, and
/// not `.` or `..`.
pub fn is_valid_record_key(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 || s == "." || s == ".." {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'~'))
}

#[cfg(test)]
mod tests;
