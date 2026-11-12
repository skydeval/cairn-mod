//! Definitions and reasons as rows, to and from the
//! [`LabelValues`] and [`ReasonList`] every reader already takes.
//!
//! **Fidelity.** A list written by [`insert_definitions`] or
//! [`insert_reasons`] and read back by [`definitions`] or [`reasons`] is the
//! list `load()` resolved, in its order, with one difference each: an
//! identifier or token listed twice is kept once (its first entry, which is
//! the one every check already used), and a reason group no reason names is
//! not kept (a group lives on its reasons' rows). Both are lists
//! `publish-service-record` refuses to publish (`problems()`), so no record
//! ever published from a file can differ. A reason naming no group of its
//! list keeps `group_position` null and, as today, is accepted but appears
//! in no group of the reason set record.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use crate::model::label_values::{Blurs, DefaultSetting, LabelDefinition, LabelValues, Severity};
use crate::model::reasons::{Locale, Reason, ReasonGroup, ReasonList};

fn text<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

fn parse<T: serde::de::DeserializeOwned>(column: &str, s: &str) -> Result<T, sqlx::Error> {
    serde_json::from_value(serde_json::Value::String(s.to_owned()))
        .map_err(|e| sqlx::Error::Decode(format!("{column} {s:?}: {e}").into()))
}

fn locales(v: serde_json::Value) -> Result<Vec<Locale>, sqlx::Error> {
    serde_json::from_value(v).map_err(|e| sqlx::Error::Decode(format!("locales: {e}").into()))
}

fn locales_json(l: &[Locale]) -> serde_json::Value {
    serde_json::to_value(l).unwrap_or_else(|_| serde_json::json!([]))
}

/// Write `values` as `labeler_id`'s definitions, `active`, in order, with
/// `by` and `at` as their last update. Returns the rows written.
///
/// # Errors
///
/// A database error (a definition already saved for the labeler included).
pub async fn insert_definitions(
    conn: &mut PgConnection,
    labeler_id: i64,
    values: &LabelValues,
    by: &str,
    at: DateTime<Utc>,
) -> Result<usize, sqlx::Error> {
    let mut seen = BTreeSet::new();
    let mut position = 0_i32;
    for d in &values.values {
        if !seen.insert(d.identifier.as_str()) {
            continue;
        }
        sqlx::query(
            "INSERT INTO label_definition
                 (labeler_id, identifier, severity, blurs, default_setting, adult_only, locales,
                  position, state, updated_at, updated_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active', $9, $10)",
        )
        .bind(labeler_id)
        .bind(&d.identifier)
        .bind(text(&d.severity))
        .bind(text(&d.blurs))
        .bind(text(&d.default_setting))
        .bind(d.adult_only)
        .bind(locales_json(&d.locales))
        .bind(position)
        .bind(at)
        .bind(by)
        .execute(&mut *conn)
        .await?;
        position += 1;
    }
    Ok(seen.len())
}

/// `labeler_id`'s **active** definitions, in their order (: what a label
/// event may create and what the service record lists).
///
/// # Errors
///
/// A database error, or a stored value that does not parse.
pub async fn definitions(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<LabelValues, sqlx::Error> {
    type Row = (String, String, String, String, bool, serde_json::Value);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT identifier, severity, blurs, default_setting, adult_only, locales
         FROM label_definition WHERE labeler_id = $1 AND state = 'active'
         ORDER BY position, id",
    )
    .bind(labeler_id)
    .fetch_all(conn)
    .await?;
    let values = rows
        .into_iter()
        .map(
            |(identifier, severity, blurs, default_setting, adult_only, l)| {
                Ok(LabelDefinition {
                    identifier,
                    severity: parse::<Severity>("severity", &severity)?,
                    blurs: parse::<Blurs>("blurs", &blurs)?,
                    default_setting: parse::<DefaultSetting>("default_setting", &default_setting)?,
                    adult_only,
                    locales: locales(l)?,
                })
            },
        )
        .collect::<Result<_, sqlx::Error>>()?;
    Ok(LabelValues { values })
}

/// Write `list` as `labeler_id`'s reasons, `active`, in order, each carrying
/// its group's id, place and names. Returns the rows written.
///
/// # Errors
///
/// A database error (a reason already saved for the labeler included).
pub async fn insert_reasons(
    conn: &mut PgConnection,
    labeler_id: i64,
    list: &ReasonList,
    by: &str,
    at: DateTime<Utc>,
) -> Result<usize, sqlx::Error> {
    // A group id listed twice keeps its first place and names, as the
    // reason set record's lookup by id does.
    let mut groups: BTreeMap<&str, (i32, &[Locale])> = BTreeMap::new();
    for (i, g) in list.groups.iter().enumerate() {
        let i = i32::try_from(i).unwrap_or(i32::MAX);
        groups.entry(g.id.as_str()).or_insert((i, &g.locales));
    }
    let mut seen = BTreeSet::new();
    let mut position = 0_i32;
    for r in &list.reasons {
        if !seen.insert(r.token.as_str()) {
            continue;
        }
        let group = groups.get(r.group.as_str());
        sqlx::query(
            "INSERT INTO report_reason
                 (labeler_id, token, group_id, group_position, group_locales, locales, position,
                  state, updated_at, updated_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9)",
        )
        .bind(labeler_id)
        .bind(&r.token)
        .bind(&r.group)
        .bind(group.map(|g| g.0))
        .bind(group.map(|g| locales_json(g.1)))
        .bind(locales_json(&r.locales))
        .bind(position)
        .bind(at)
        .bind(by)
        .execute(&mut *conn)
        .await?;
        position += 1;
    }
    Ok(seen.len())
}

/// `labeler_id`'s **active** reasons: the groups in their order, the
/// reasons in theirs.
///
/// # Errors
///
/// A database error, or a stored value that does not parse.
pub async fn reasons(conn: &mut PgConnection, labeler_id: i64) -> Result<ReasonList, sqlx::Error> {
    type Row = (
        String,
        String,
        Option<i32>,
        Option<serde_json::Value>,
        serde_json::Value,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT token, group_id, group_position, group_locales, locales
         FROM report_reason WHERE labeler_id = $1 AND state = 'active'
         ORDER BY position, id",
    )
    .bind(labeler_id)
    .fetch_all(conn)
    .await?;
    let mut groups: BTreeMap<i32, ReasonGroup> = BTreeMap::new();
    let mut reasons = Vec::with_capacity(rows.len());
    for (token, group, group_position, group_locales, l) in rows {
        if let (Some(p), Some(gl)) = (group_position, group_locales)
            && !groups.contains_key(&p)
        {
            groups.insert(
                p,
                ReasonGroup {
                    id: group.clone(),
                    locales: locales(gl)?,
                },
            );
        }
        reasons.push(Reason {
            token,
            group,
            locales: locales(l)?,
        });
    }
    Ok(ReasonList {
        groups: groups.into_values().collect(),
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list with a duplicate, a malformed token, a reason naming no group
    /// and a group named by no reason, as `load()` keeps them.
    const ODD_REASONS: &str = r#"
[[groups]]
id = "b"
locales = [{ lang = "en", name = "B" }]

[[groups]]
id = "a"
locales = [{ lang = "en", name = "A" }, { lang = "fr", name = "Ah" }]

[[groups]]
id = "empty"
locales = [{ lang = "en", name = "Nobody" }]

[[reasons]]
token = "tools.ozone.report.defs#reasonMisleadingSpam"
group = "a"
locales = [{ lang = "en", name = "Spam", description = "Spam" }]

[[reasons]]
token = "com.atproto.moderation.defs#reasonSpam"
group = "b"

[[reasons]]
token = "tools.ozone.report.defs#reasonMisleadingSpam"
group = "b"

[[reasons]]
token = "not a token"
group = "a"

[[reasons]]
token = "tools.cairn.report.defs#reasonTransphobia"
group = "nowhere"
"#;

    #[crate::testing::cairn_test]
    async fn the_default_lists_read_back_exactly(pool: sqlx::PgPool) {
        let mut conn = pool.acquire().await.unwrap();
        let at = Utc::now();
        let values = LabelValues::default_set();
        let list = ReasonList::default_list();
        assert_eq!(
            insert_definitions(&mut conn, 1, &values, "operator", at)
                .await
                .unwrap(),
            22
        );
        assert_eq!(
            insert_reasons(&mut conn, 1, &list, "operator", at)
                .await
                .unwrap(),
            61
        );
        assert_eq!(definitions(&mut conn, 1).await.unwrap(), values);
        assert_eq!(reasons(&mut conn, 1).await.unwrap(), list);
    }

    /// A file's odd entries: every check answers as it did, and the reason
    /// set record differs only by the group no reason names.
    #[crate::testing::cairn_test]
    async fn an_odd_reasons_file_reads_back_with_the_same_answers(pool: sqlx::PgPool) {
        let mut conn = pool.acquire().await.unwrap();
        let list = ReasonList::from_toml(ODD_REASONS).unwrap();
        insert_reasons(&mut conn, 1, &list, "operator", Utc::now())
            .await
            .unwrap();
        let back = reasons(&mut conn, 1).await.unwrap();
        for r in &list.reasons {
            assert_eq!(
                back.accepts(&r.token),
                list.accepts(&r.token),
                "{}",
                r.token
            );
        }
        assert!(!back.accepts("tools.ozone.report.defs#reasonOther"));
        assert_eq!(back.tokens(), list.tokens());
        // Groups in the file's order (b before a); the empty group is gone.
        let ids: Vec<&str> = back.groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["b", "a"]);
        assert_eq!(back.groups[1].locales, list.groups[1].locales);
        let mut expected = list.clone();
        expected.groups.retain(|g| g.id != "empty");
        expected.reasons.remove(2);
        assert_eq!(back, expected);
        assert_eq!(back.reason_set_record("t"), expected.reason_set_record("t"));
    }

    #[crate::testing::cairn_test]
    async fn a_definitions_file_reads_back_and_removed_ones_are_left_out(pool: sqlx::PgPool) {
        let text = r#"
[[values]]
identifier = "spam"
severity = "alert"
blurs = "none"
default_setting = "hide"
adult_only = true
locales = [{ lang = "en", name = "Spam", description = "Unwanted posts" }, { lang = "de", name = "Spam" }]

[[values]]
identifier = "parody"
severity = "inform"
blurs = "media"

[[values]]
identifier = "spam"
severity = "none"
blurs = "content"
"#;
        let values = LabelValues::from_toml(text).unwrap();
        let mut conn = pool.acquire().await.unwrap();
        assert_eq!(
            insert_definitions(&mut conn, 1, &values, "operator", Utc::now())
                .await
                .unwrap(),
            2
        );
        let back = definitions(&mut conn, 1).await.unwrap();
        assert_eq!(back.values.as_slice(), &values.values[..2]);
        sqlx::query("UPDATE label_definition SET state = 'removed' WHERE identifier = 'spam'")
            .execute(&mut *conn)
            .await
            .unwrap();
        let back = definitions(&mut conn, 1).await.unwrap();
        assert_eq!(back.identifiers(), ["parody"]);
        assert!(!back.is_configured("spam"));
    }
}
