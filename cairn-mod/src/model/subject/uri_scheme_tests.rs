//! Migration 0035 and the one identity of an Umbrae post across its two
//! spellings, against the database.

use sqlx::PgPool;

use super::*;

const OWNER: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";

fn new_form() -> String {
    format!(
        "at:space/{OWNER}/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.post/3kpostaaaaaa2"
    )
}

fn old_form() -> String {
    format!(
        "at://{OWNER}/space/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.post/3kpostaaaaaa2"
    )
}

/// 0035 run again over rows written in the old form (its functions are
/// replaced, its inserts are no-ops the second time).
async fn rerun_migration(pool: &PgPool) {
    let sql = include_str!("../../../migrations/0035_umbrae_uri_scheme.sql")
        .replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION")
        .replace("SET LOCAL lock_timeout = '5s';", "");
    sqlx::raw_sql(&sql).execute(pool).await.unwrap();
}

async fn one(pool: &PgPool, sql: &str) -> String {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// An event row on the Umbrae post, its URI spelled `uri`, as a chain link
/// (zero hashes: the chain is not verified here).
async fn event(pool: &PgPool, uri: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO moderation_event
             (action, subject_type, subject_did, subject_record_path, subject_uri, created_by,
              created_at, chain_seq, prev_hash, hash)
         VALUES ('modEventReport', 'record', $1, $2, $2, 'did:plc:reporterzaaaaaaaaaaaaaaa',
                 clock_timestamp(),
                 (SELECT 1 + greatest(
                      (SELECT coalesce(max(chain_seq), 0) FROM moderation_event),
                      (SELECT coalesce(max(chain_seq), 0) FROM kryphocron_view))),
                 decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))
         RETURNING id",
    )
    .bind(AUTHOR)
    .bind(uri)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// 0035 writes no signed or chained table: `label` (signed), the audit
/// chain's tables, and `umbrae_record` (content-addressed; its old-form
/// labels are issued again instead).
#[test]
fn the_migration_writes_no_signed_or_chained_table() {
    let sql = include_str!("../../../migrations/0035_umbrae_uri_scheme.sql");
    let written: Vec<&str> = sql
        .lines()
        .filter_map(|l| l.trim().strip_prefix("UPDATE "))
        .map(|rest| rest.split_whitespace().next().unwrap_or_default())
        .collect();
    assert!(
        written.contains(&"moderation_subject_status"),
        "{written:?}"
    );
    for table in [
        "label",
        "moderation_event",
        "kryphocron_view",
        "label_action",
        "config_change",
        "umbrae_record",
    ] {
        assert!(!written.contains(&table), "{table} is written: {written:?}");
    }
}

/// 0035 rewrites cairn's own keys and lookups to the new form and leaves
/// the signed and chained rows alone; afterwards the post's status, reports
/// and old-form events are all found from its one subject.
#[crate::testing::cairn_test]
async fn the_migration_rewrites_keys_and_leaves_signed_and_chained_rows(pool: PgPool) {
    let (old, new) = (old_form(), new_form());
    let ev = event(&pool, &old).await;
    for sql in [
        "INSERT INTO moderation_subject_status (did, record_path, review_state, created_at,
                                                updated_at)
         VALUES ($1, $2, 'open', clock_timestamp(), clock_timestamp())",
        "INSERT INTO report (event_id, queue_id, is_muted, status, report_type, did, record_path,
                             reporter_did, created_at, updated_at)
         VALUES ($3, -1, false, 'open', 'x', $1, $2, 'did:plc:reporterzaaaaaaaaaaaaaaa',
                 clock_timestamp(), clock_timestamp())",
        "INSERT INTO umbrae_evidence (event_id, uri) VALUES ($3, $2)",
        "INSERT INTO report_snapshot (event_id, uri, status) VALUES ($3, $2, 'matched')",
        "INSERT INTO subject_snapshot (uri, did, cid, value_cbor, source, cid_source, provenance,
                                       fetched_at, observed_at)
         VALUES ($2, $1, 'bafyx', '\\xa0', 'prism_index', 'given', 'index', clock_timestamp(),
                 clock_timestamp())",
        "INSERT INTO kryphocron_view (moderator_did, subject_uri, cid, basis, rationale, created_at,
                                   chain_seq, prev_hash, hash)
         VALUES ('did:plc:moderatorzaaaaaaaaaaaaaa', $2, 'bafyx', 'record', 'r',
                 clock_timestamp(), 1000000, decode(repeat('00', 32), 'hex'),
                 decode(repeat('00', 32), 'hex'))",
    ] {
        sqlx::query(sql)
            .bind(AUTHOR)
            .bind(&old)
            .bind(ev)
            .execute(&pool)
            .await
            .unwrap();
    }
    // A public record is left exactly as it is.
    sqlx::query("INSERT INTO report_snapshot (event_id, uri, status) VALUES ($1, $2, 'matched')")
        .bind(event(&pool, &format!("at://{AUTHOR}/app.bsky.feed.post/3k")).await)
        .bind(format!("at://{AUTHOR}/app.bsky.feed.post/3k"))
        .execute(&pool)
        .await
        .unwrap();

    rerun_migration(&pool).await;

    for (sql, want) in [
        (
            "SELECT record_path FROM moderation_subject_status WHERE did = 'did:plc:authorzaaaaaaaaaaaaaaaaa'",
            &new,
        ),
        ("SELECT record_path FROM report", &new),
        ("SELECT uri FROM umbrae_evidence", &new),
        ("SELECT uri FROM subject_snapshot", &new),
        // Chained: never rewritten.
        (
            "SELECT subject_record_path FROM moderation_event WHERE id = (SELECT min(id) FROM moderation_event)",
            &old,
        ),
        (
            "SELECT subject_uri FROM moderation_event WHERE id = (SELECT min(id) FROM moderation_event)",
            &old,
        ),
        ("SELECT subject_uri FROM kryphocron_view", &old),
    ] {
        assert_eq!(&one(&pool, sql).await, want, "{sql}");
    }
    let snapshots: Vec<String> =
        sqlx::query_scalar("SELECT uri FROM report_snapshot ORDER BY event_id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        snapshots,
        vec![new.clone(), format!("at://{AUTHOR}/app.bsky.feed.post/3k")]
    );
    // The SQL helpers agree with the Rust ones.
    let canonical: String = sqlx::query_scalar("SELECT cairn_umbrae_canonical($1)")
        .bind(&old)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(canonical, new);
    let legacy: Option<String> = sqlx::query_scalar("SELECT cairn_umbrae_legacy($1)")
        .bind(&new)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(legacy, Some(old.clone()));
    let public: Option<String> = sqlx::query_scalar("SELECT cairn_umbrae_legacy($1)")
        .bind(format!("at://{AUTHOR}/app.bsky.feed.post/3k"))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(public, None);

    // One subject: its status and report by its keys, and its old-form
    // event by its event key, from either spelling.
    for spelled in [&old, &new] {
        let s = Subject::umbrae_screen(spelled).unwrap();
        let mut qb =
            sqlx::QueryBuilder::new("SELECT count(*) FROM moderation_subject_status WHERE ");
        s.status_key().push_where(&mut qb, "");
        let n: i64 = qb.build_query_scalar().fetch_one(&pool).await.unwrap();
        assert_eq!(n, 1, "status, {spelled}");
        let mut qb = sqlx::QueryBuilder::new("SELECT count(*) FROM report WHERE ");
        s.report_key().push_where(&mut qb, "");
        let n: i64 = qb.build_query_scalar().fetch_one(&pool).await.unwrap();
        assert_eq!(n, 1, "report, {spelled}");
        let mut qb = sqlx::QueryBuilder::new("SELECT count(*) FROM moderation_event WHERE ");
        s.event_key().push_where(&mut qb, "");
        let n: i64 = qb.build_query_scalar().fetch_one(&pool).await.unwrap();
        assert_eq!(n, 1, "event, {spelled}");
    }
    // The fold's joins pair the old-form event with the rewritten status.
    let n: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM moderation_event e JOIN moderation_subject_status s ON {}",
        sql::event_status_join("s", "e")
    ))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    let n: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM moderation_subject_status s JOIN moderation_event e ON {}",
        sql::status_event_join("s", "e")
    ))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    // An old-form event row reads back as the post itself.
    let key: keys::EventKey = sqlx::query_as(&format!(
        "SELECT {} FROM moderation_event WHERE id = $1",
        keys::EVENT_KEY_COLUMNS
    ))
    .bind(ev)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(key.to_subject(), Subject::umbrae_screen(&new).unwrap());
}

/// An open post is one row under the new form, whichever spelling the report
/// or the reader used, and the table takes no old form.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn an_open_post_answers_to_both_spellings(pool: PgPool) {
    use crate::model::opened::{Reader, may_read, may_read_among, open_reported};
    let (old, new) = (old_form(), new_form());
    let ev = event(&pool, &old).await;
    let mut c = pool.acquire().await.unwrap();
    let subject = Subject::umbrae_screen(&old).unwrap();
    assert!(!may_read(&mut c, Reader::Worker, &subject).await.unwrap());
    open_reported(&mut c, ev, &subject, None, false)
        .await
        .unwrap();
    assert_eq!(one(&pool, "SELECT uri FROM opened_post").await, new);
    let open = may_read_among(&mut c, Reader::Worker, &[&old, &new])
        .await
        .unwrap();
    for spelled in [&old, &new] {
        let s = Subject::umbrae_screen(spelled).unwrap();
        assert!(may_read(&mut c, Reader::Worker, &s).await.unwrap());
        assert!(open.has(spelled), "{spelled}");
    }
    sqlx::query(
        "INSERT INTO opened_post (uri, event_id, reported_uri, reason, hops, climb, next_at)
         VALUES ($1, $2, $1, 'reported', 0, 'done', clock_timestamp())",
    )
    .bind(&old)
    .bind(ev)
    .execute(&pool)
    .await
    .unwrap_err();
}
