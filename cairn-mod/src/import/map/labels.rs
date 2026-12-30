//! `label`, in Ozone id order: `id` and `seq` both Ozone's id, every value
//! verbatim, and each row's `event_id` from one sorted pass over the source
//! (no lookup per label).
//!
//! **Signatures.** A row signed by the current key is copied as it is (one
//! that does not verify is noted). Any other row, unsigned or signed by an
//! older key, is signed now with the current key, Ozone's own rule on read;
//! the old signature goes to `label_sig_history` with the key it verifies
//! under, or, under no known key, into its item.
//!
//! **Another `src`** is held whole, never written.
//!
//! **`event_id`**: the label rows and the events that can match, each
//! expanded to one row per value it names (and `!takedown`/`!suspend` for a
//! takedown or a reversal), in one stream ordered by (subject, value, time,
//! events before labels, event id, label id); each label takes the latest
//! event of its group before it when that event's time is within 5 s
//! before the label's `cts`. Times compare as timestamps, never as text.

use std::collections::BTreeMap;

use base64::Engine as _;
use serde_json::json;

use super::super::items::DataItem;
use super::super::read::{Col, SrcRow, Ty, select_list};
use super::super::refusal::Refusal;
use super::util::Stream;
use super::{Ctx, Out, col_or_null};
use crate::db::copy::{Batch, Field};
use crate::model::labels::store::ImportedLabel;
use crate::model::labels::{Label, sign_label, verify_label};

const T: &str = "label";

const COLS: &[Col] = &[
    ("id", Ty::Int),
    ("src", Ty::Text),
    ("uri", Ty::Text),
    ("cid", Ty::Text),
    ("val", Ty::Text),
    ("neg", Ty::Bool),
    ("cts", Ty::Text),
    ("exp", Ty::Text),
    ("signingKeyId", Ty::Int),
];

/// The `label_sig_history` `COPY`.
pub const SIG_HISTORY_COPY: super::super::nulls::CopyTable = super::super::nulls::CopyTable {
    table: "label_sig_history",
    columns: &[
        super::super::nulls::col(
            "label_id",
            super::super::nulls::Src::Direct("label", "id"),
            true,
        ),
        super::super::nulls::col("key_id", super::super::nulls::Src::Const, true),
        super::super::nulls::col(
            "sig",
            super::super::nulls::Src::Direct("label", "sig"),
            true,
        ),
        super::super::nulls::col("replaced_at", super::super::nulls::Src::Const, true),
    ],
};

/// What the label pass found.
#[derive(Debug, Clone, Default)]
pub struct Found {
    /// The highest service-DID label id written.
    pub service_max: Option<i64>,
    /// The highest label id of any `src`.
    pub max: Option<i64>,
    /// Every value a written row names, with its count.
    pub values: BTreeMap<String, i64>,
}

/// The label stream with each row's matched event, in id order.
fn stream_sql(ctx: &Ctx<'_>) -> Option<String> {
    let shape = &ctx.shape;
    if !shape.has_table(T) {
        return None;
    }
    let me = shape.has_table("moderation_event");
    let neg = col_or_null(shape, "moderation_event", "e", "negateLabelVals");
    let create = col_or_null(shape, "moderation_event", "e", "createLabelVals");
    let ecid = col_or_null(shape, "moderation_event", "e", "subjectCid");
    let euri = col_or_null(shape, "moderation_event", "e", "subjectUri");
    let ets = col_or_null(shape, "moderation_event", "e", "createdAt");
    let events = if me {
        format!(
            "SELECT 0 AS kind, e.id::bigint AS eid, NULL::bigint AS lid,
                    ({ets})::timestamptz AS ts,
                    CASE WHEN v IN ('!takedown', '!suspend') AND {euri} LIKE 'at://%'
                         THEN {euri} || ' ' || coalesce({ecid}, '')
                         ELSE coalesce({euri}, e.\"subjectDid\") END::text AS subj,
                    v::text AS val
             FROM moderation_event e
             CROSS JOIN LATERAL unnest(
                 string_to_array(coalesce({create}, '') || ' ' || coalesce({neg}, ''), ' ')
                 || CASE WHEN e.action LIKE '%#modEventTakedown'
                           OR e.action LIKE '%#modEventReverseTakedown'
                         THEN ARRAY['!takedown', '!suspend'] ELSE ARRAY[]::text[] END) AS v
             WHERE v <> ''
             UNION ALL "
        )
    } else {
        String::new()
    };
    let labels = "SELECT 1 AS kind, NULL::bigint AS eid, l.id::bigint AS lid,
                         l.cts::timestamptz AS ts,
                         CASE WHEN l.val IN ('!takedown', '!suspend') AND l.uri LIKE 'at://%'
                              THEN l.uri || ' ' || l.cid ELSE l.uri END::text AS subj,
                         l.val::text AS val
                  FROM label l";
    let sig = if shape.has_column(T, "sig") {
        "encode(t.sig, 'base64')"
    } else {
        "NULL::text"
    };
    Some(format!(
        "SELECT {}, {sig} AS sig64, m.event_id
         FROM label t
         LEFT JOIN (
             SELECT lid, CASE WHEN ev_ts IS NOT NULL AND ev_ts <= ts
                                   AND ev_ts >= ts - interval '5 seconds'
                              THEN ev_id END AS event_id
             FROM (
                 SELECT kind, lid, ts,
                        max(eid) OVER g AS ev_id,
                        max(ts) FILTER (WHERE kind = 0) OVER g AS ev_ts
                 FROM (
                     SELECT s.*, count(eid) OVER (
                                 PARTITION BY subj, val ORDER BY ts, kind, eid, lid
                                 ROWS UNBOUNDED PRECEDING) AS grp
                     FROM ({events}{labels}) s) x
                 WINDOW g AS (PARTITION BY subj, val, grp)) y
             WHERE kind = 1) m ON m.lid = t.id
         ORDER BY t.id",
        select_list(shape, T, "t", COLS)
    ))
}

/// The source's `signing_key` rows: id → `did:key`.
async fn signing_keys(ctx: &mut Ctx<'_>) -> Result<BTreeMap<i64, String>, Refusal> {
    if !ctx.shape.has_table("signing_key") {
        return Ok(BTreeMap::new());
    }
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT id::bigint, key::text FROM signing_key")
        .fetch_all(&mut *ctx.src)
        .await
        .map_err(|e| Refusal::source_read(&e, "signing_key"))?;
    Ok(rows.into_iter().collect())
}

fn multibase(did_key: &str) -> &str {
    did_key.strip_prefix("did:key:").unwrap_or(did_key)
}

/// Whether cairn's label reads take `exp`: a time, or the `+NNNNNN-…` a
/// JavaScript date past the year 9999 prints
/// ([`crate::model::labels::store::exp_time_sql`]).
fn exp_readable(exp: &str) -> bool {
    match exp.strip_prefix('+') {
        Some(rest) => rest
            .split_once('-')
            .is_some_and(|(y, _)| y.len() > 4 && y.bytes().all(|b| b.is_ascii_digit())),
        // The signed years `ozone_time` takes, Postgres does not.
        None => {
            !exp.trim_start().starts_with(['+', '-'])
                && super::super::read::ozone_time(exp).is_some()
        }
    }
}

/// The label pass.
///
/// # Errors
///
/// A current-key row whose signature is not 64 bytes, an unparseable
/// `cts` or `exp`, or a failed read or write.
pub async fn run(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<Found, Refusal> {
    let mut found = Found::default();
    let keys = signing_keys(ctx).await?;
    let current = ctx.key.did_key();
    let current_source_id = keys.iter().find(|(_, k)| **k == current).map(|(id, _)| *id);
    let older: Vec<(String, Option<i64>)> = ctx.older_keys.clone();
    let sql = stream_sql(ctx);
    let mut stream = Stream::open(ctx.src, "import_labels", T, sql).await?;
    let s = ctx.s;
    loop {
        let rows = stream.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(T, rows.len() as u64);
        let mut labels = Vec::new();
        let mut history = Batch::new(SIG_HISTORY_COPY.columns.len());
        let mut items = Vec::new();
        for row in &rows {
            let r = SrcRow::new(T, row);
            let id = r.req_int("id", &"?")?;
            let sid = id.to_string();
            found.max = found.max.max(Some(id));
            let src = r.req_text("src", &id)?;
            if src != ctx.service_did {
                let mut held = r.to_json(COLS)?;
                held["sig"] = r.text("sig64")?.into();
                items.push(DataItem::held(T, &sid, "label_other_src", json!({}), held));
                out.tally.skipped(T, 1);
                continue;
            }
            let uri = r.req_text("uri", &id)?;
            let cid = r.text("cid")?.unwrap_or_default();
            let cts = r.req_text("cts", &id)?;
            if super::super::read::ozone_time(&cts).is_none() {
                return Err(Refusal::SourceInvalid(format!(
                    "label {id}: cts is not a time ({} bytes)",
                    cts.len()
                )));
            }
            let exp = r.text("exp")?;
            if exp.as_deref().is_some_and(|e| !exp_readable(e)) {
                return Err(Refusal::SourceInvalid(format!(
                    "label {id}: exp is not a time ({} bytes)",
                    exp.as_deref().map_or(0, str::len)
                )));
            }
            let signing_key_id = r.int("signingKeyId")?;
            let old_sig: Option<Vec<u8>> = r
                .text("sig64")?
                .map(|b| base64::engine::general_purpose::STANDARD.decode(b.replace('\n', "")))
                .transpose()
                .map_err(|_| Refusal::SourceInvalid(format!("label {id}: its sig is not bytes")))?;
            let mut label = Label {
                ver: 1,
                src,
                uri: uri.clone(),
                cid: (!cid.is_empty()).then(|| cid.clone()),
                val: r.req_text("val", &id)?,
                neg: r.boolean("neg")?.unwrap_or(false),
                cts,
                exp,
                sig: None,
            };
            let is_current = signing_key_id.is_some() && signing_key_id == current_source_id;
            if is_current && let Some(bytes) = &old_sig {
                let sig: [u8; 64] = bytes.as_slice().try_into().map_err(|_| {
                    Refusal::SourceInvalid(format!(
                        "label {id}: a current-key signature of {} bytes, not 64",
                        bytes.len()
                    ))
                })?;
                label.sig = Some(sig);
                if verify_label(multibase(&current), &label).is_err() {
                    items.push(DataItem::noted(
                        T,
                        &sid,
                        "label_signature_unverifiable",
                        json!({}),
                    ));
                }
            } else {
                // Re-signed with the current key; the old signature kept.
                if let Some(bytes) = &old_sig {
                    let mut probe = label.clone();
                    let verifier = <[u8; 64]>::try_from(bytes.as_slice()).ok().and_then(|sig| {
                        probe.sig = Some(sig);
                        let named = signing_key_id.and_then(|k| keys.get(&k)).cloned();
                        named
                            .into_iter()
                            .chain(std::iter::once(current.clone()))
                            .chain(older.iter().map(|(k, _)| k.clone()))
                            .find(|k| verify_label(multibase(k), &probe).is_ok())
                    });
                    let key_row = verifier.as_ref().and_then(|k| {
                        if *k == current {
                            Some(ctx.current_key_id)
                        } else {
                            older.iter().find(|(o, _)| o == k).map(|(_, id)| *id)
                        }
                    });
                    match key_row {
                        Some(key_id) => {
                            if out.writing() && key_id.is_none() {
                                return Err(Refusal::SelfCheck(format!(
                                    "label {id}: the key its signature verifies under has no row"
                                )));
                            }
                            history.push(&[
                                Field::Int8(id),
                                Field::int8_opt(key_id),
                                Field::Bytes(bytes.clone()),
                                Field::Timestamptz(s),
                            ]);
                            items.push(DataItem::transformed(
                                T,
                                &sid,
                                "label_resigned_at_import",
                                json!({}),
                            ));
                        }
                        None => items.push(DataItem::transformed(
                            T,
                            &sid,
                            "label_resigned_unknown_key",
                            json!({
                                "sig": base64::engine::general_purpose::STANDARD.encode(bytes),
                                "signingKeyId": signing_key_id,
                            }),
                        )),
                    }
                } else {
                    items.push(DataItem::transformed(
                        T,
                        &sid,
                        "label_signed_at_import",
                        json!({}),
                    ));
                }
                label.sig = Some(
                    sign_label(&ctx.key, &label)
                        .map_err(|e| Refusal::SelfCheck(format!("label {id}: {e}")))?,
                );
            }
            if uri.contains("/tools.kryphocron.") {
                items.push(DataItem::noted(
                    T,
                    &sid,
                    "label_on_kryphocron_subject",
                    json!({}),
                ));
            }
            *found.values.entry(label.val.clone()).or_default() += 1;
            found.service_max = Some(id);
            labels.push(ImportedLabel {
                id,
                label,
                signed_by_key: None,
                event_id: r.int("event_id")?,
            });
        }
        out.labels(&labels).await?;
        out.copy(&SIG_HISTORY_COPY, history).await?;
        out.items(items).await?;
    }
    stream.close(ctx.src).await?;
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::exp_readable;

    #[test]
    fn only_an_exp_the_label_reads_take_is_imported() {
        for ok in [
            "2026-01-01T00:00:00.000Z",
            "2026-01-01 00:00:00.123+00",
            "+013434-05-01T00:00:00.000Z",
        ] {
            assert!(exp_readable(ok), "{ok}");
        }
        for bad in ["", "never", "+1-2", "+-1", "-000001-01-01T00:00:00.000Z"] {
            assert!(!exp_readable(bad), "{bad}");
        }
    }
}
