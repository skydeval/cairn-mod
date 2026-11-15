//! The label lookup keys' comparisons. `label_uri_left_idx` holds
//! `(left(uri, 512), cairn_key_digest(uri))` and `label_key_left_idx`
//! `(src, left(uri, 256), cairn_key_digest(uri), left(cid, 64), left(val,
//! 64), id DESC)`; an expression index serves only a query that states its
//! expression, so every read of `label` by URI goes through these.

use sqlx::{Postgres, QueryBuilder};

use crate::model::subject::keys::dot;
use crate::model::subject::{Pred, cut, key_digest};

/// `alias.uri = $u` with its 512-character prefix and digest
/// (`label_uri_left_idx`).
pub fn uri_sql(alias: &str, uri: &str) -> Pred {
    Pred::prefixed(&format!("{}uri", dot(alias)), 512, uri)
}

/// `alias.src = $s AND alias.uri = $u` with the URI's 256-character prefix
/// and digest (`label_key_left_idx`, for the reads that bind `src`).
pub fn key_sql(alias: &str, src: &str, uri: &str) -> Pred {
    let a = dot(alias);
    Pred::sql(format!("{a}src = "))
        .and_text(src)
        .and(Pred::prefixed(&format!("{a}uri"), 256, uri))
}

/// `alias.uri = expr` with the prefix and digest of `expr`, another
/// relation's column (a correlated read).
pub fn uri_col_sql(alias: &str, expr: &str) -> String {
    let a = dot(alias);
    format!(
        "left({a}uri, 512) = left({expr}, 512) \
         AND cairn_key_digest({a}uri) = cairn_key_digest({expr}) AND {a}uri = {expr}"
    )
}

/// The "no newer row of the same label" self-join of `n` on `l`, every
/// column of `label_key_left_idx` but `id` bound.
pub const LATEST_JOIN_SQL: &str = "n.src = l.src AND left(n.uri, 256) = left(l.uri, 256) \
     AND cairn_key_digest(n.uri) = cairn_key_digest(l.uri) AND left(n.cid, 64) = left(l.cid, 64) \
     AND left(n.val, 64) = left(l.val, 64) AND n.uri = l.uri AND n.cid = l.cid AND n.val = l.val";

/// `alias.uri = ANY(uris)`, with the prefixes and digests bound as arrays
/// computed here (`= ANY` of an expression over the list is no index
/// qualifier): `left(uri, 512) = ANY($cut) AND cairn_key_digest(uri) =
/// ANY($digest) AND uri = ANY($uris)`.
pub fn push_uri_any(qb: &mut QueryBuilder<'_, Postgres>, alias: &str, uris: &[String]) {
    let a = dot(alias);
    let cuts: Vec<String> = uris.iter().map(|u| cut(u, 512)).collect();
    let digests: Vec<Vec<u8>> = uris.iter().map(|u| key_digest(u)).collect();
    qb.push(format!("left({a}uri, 512) = ANY("))
        .push_bind(cuts)
        .push(format!(") AND cairn_key_digest({a}uri) = ANY("))
        .push_bind(digests)
        .push(format!(") AND {a}uri = ANY("))
        .push_bind(uris.to_vec())
        .push(")");
}
