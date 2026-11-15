//! The enforcement outbox: PDS takedown rows, the pusher and
//! reconcile.

pub mod own_takedown;
pub mod pusher;
pub mod release;
pub mod rename;
pub mod restore;
pub mod rows;

/// Several moderation labelers on one subject.
#[cfg(test)]
mod multi_tests;

use crate::model::subject::Pred;
use crate::model::subject::keys::dot;

/// The outbox's record rows of `uri` over `alias`: `kind = 'record'` and
/// the URI's 512-character prefix, digest and value, the comparison the
/// record key `(left(uri, 512), cairn_key_digest(uri), target_did)`
/// serves.
pub fn record_sql(alias: &str, uri: &str) -> Pred {
    let a = dot(alias);
    Pred::sql(format!("{a}kind = 'record'")).and(Pred::prefixed(&format!("{a}uri"), 512, uri))
}

/// The SQL test of "may still be applied" on outbox row `alias`.
pub fn may_be_applied(alias: &str) -> String {
    let a = dot(alias);
    format!(
        "({a}applied OR {a}pushed_applied OR {a}pushed_generation < {a}generation \
         OR {a}uncertain_until <> '-infinity' OR {a}dead OR {a}reconcile_failed)"
    )
}
