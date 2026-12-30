//! In-space labels: a community labeler's labels written into the
//! community's own Umbrae, as Umbrae's in-space label record
//! (`com.atproto.label.record`), in the labeler account's repo.
//!
//! - **Which labels.** Umbrae gives each label one home ([`home`]): an
//!   unrestricted label on an Umbrae post or repost in a community Umbrae,
//!   written by the community's named labeler, may live in the post's own
//!   Umbrae. A restricted label (with an audience), a label on an account or
//!   a public record, and any label on a group, followers or other Umbrae
//!   stays in the labeler Umbrae only. cairn writes in-space only into
//!   Umbrae of its own community (the key `community_skey` gives for its
//!   `{app, key}`).
//! - **In addition, not instead.** Every label is still written to the
//!   labeler's records and reaches the community's app over the direct
//!   methods. The in-space record is a second copy that apps
//!   syncing the post's Umbrae read.
//! - **The outbox** (`umbrae_space_label`): one row per (labeler, subject,
//!   value), set in the label's own transaction ([`note`]) to whether the
//!   label should be in-space now. A worker ([`Worker::run_once`]) writes
//!   what is missing with `com.atproto.space.createRecord` and deletes what
//!   is no longer wanted with `com.atproto.space.deleteRecord`, through the
//!   labeler account's kept OAuth session ([`Session`]). Removal is always
//!   a delete: no record carrying `neg` is ever written, and Umbrae ignores
//!   one. A failure keeps the row, with its reason, for a later try and for
//!   the Overview's retry; the direct-path label is untouched by it.
//! - **Checks before any write.** A session must be held whose granted scope
//!   covers in-space label writes; the community's app must name that
//!   account as the community's labeler (`getCommunity`, asked through the
//!   account's PDS, since the account's own PDS answers 200 even for a write
//!   the Umbrae won't take); and the labeler's Umbrae policy must pass its
//!   check. Any that fails writes nothing in-space. A delete needs the
//!   session alone: a label must be removable from a community that no
//!   longer names the account or that a twin no longer lists.
//! - **Takedowns.** A community labeler's `!takedown` on one of the
//!   community's posts is an ordinary in-space label here, and Umbrae counts
//!   it as the community's takedown.
//! - **Reading.** cairn never reads in-space labels back: what it wrote is
//!   in its outbox rows, so no other writer's label is ever taken as cairn's.
//!
//! Nothing here logs above `DEBUG`, and no line carries a subject, a value,
//! a token or an Umbrae id.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use tokio::time::Instant;
use umbrae_core::drisl::Value as Drisl;
use umbrae_core::uri::SpaceRecordUri;
use umbrae_lexicons::{LabelSubject, SPACE_LABEL, SPACE_TYPE, community_skey, label_subject};

use super::community::{Community, community_ref};
use super::lex::to_drisl;
use super::records;
use crate::clients::http::Answer;
use crate::verification::OAuthFail;

/// `com.atproto.space.createRecord`.
pub const CREATE_RECORD: &str = "com.atproto.space.createRecord";
/// `com.atproto.space.deleteRecord`.
pub const DELETE_RECORD: &str = "com.atproto.space.deleteRecord";
/// `tools.umbrae.community.getCommunity`.
pub const GET_COMMUNITY: &str = umbrae_lexicons::COMMUNITY_GET;

/// The rows a worker pass takes up, at most.
pub const BATCH: i64 = 50;
/// How long the app's answer on the community's labeler is kept.
pub const NAMED_TTL: Duration = Duration::from_secs(600);

/// The SQL test that a `umbrae_space_label` row needs work.
pub const PENDING_SQL: &str =
    "((wanted AND (record_uri IS NULL OR written_exp IS DISTINCT FROM exp))
      OR (NOT wanted AND record_uri IS NOT NULL))";

/// The failure shown while nobody is signed in as the labeler account.
pub const NO_SESSION: &str = "nobody is signed in as the labeler account, so nothing is written \
     into community posts; the labels still reach the community's app";

/// The in-space home of a label on `uri` from the community labeler serving
/// `community`: the post's own Umbrae, when Umbrae's rules put the label
/// there (an Umbrae post or repost in a `tools.umbrae.space` Umbrae whose key
/// is the community's). `None` for anything else: an account, a public
/// record, a group, followers or other Umbrae, another community's, or a
/// subject kind a later Umbrae adds. Whether the label is restricted is the
/// caller's ([`note`]).
pub fn home(uri: &str, community: &Community) -> Option<SpaceRecordUri> {
    let subject = match label_subject(uri)? {
        LabelSubject::HiddenPost(u) | LabelSubject::HiddenRepost(u) => u,
        _ => return None,
    };
    let reference = community_ref(&community.app, &community.key).ok()?;
    let space = subject.space();
    (space.space_type() == SPACE_TYPE && space.skey() == community_skey(&reference))
        .then_some(subject)
}

/// Record, in the label's own transaction, what a community labeler's label
/// record means for its in-space copy: an unrestricted apply on a subject
/// with an in-space [`home`] wants the copy (with its `cts` and `exp`); a
/// negation, or a restricted apply (which replaces the open label for
/// everyone), no longer wants it. Anything else changes nothing. A change
/// is due at once.
///
/// # Errors
///
/// A database error.
#[allow(clippy::too_many_arguments)]
pub async fn note(
    conn: &mut PgConnection,
    labeler_id: i64,
    community: &Community,
    uri: &str,
    val: &str,
    neg: bool,
    audience: Option<&str>,
    cts: DateTime<Utc>,
    exp: Option<DateTime<Utc>>,
    label_rkey: &str,
) -> Result<(), sqlx::Error> {
    if home(uri, community).is_none() {
        return Ok(());
    }
    if !neg && audience.is_none() {
        sqlx::query(
            "INSERT INTO umbrae_space_label
                 (labeler_id, subject, val, wanted, cts, exp, label_rkey, attempts,
                  next_attempt_at, last_error, updated_at)
             VALUES ($1, $2, $3, true, $4, $5, $6, 0, clock_timestamp(), NULL, clock_timestamp())
             ON CONFLICT (labeler_id, subject, val) DO UPDATE
             SET wanted = true, cts = EXCLUDED.cts, exp = EXCLUDED.exp,
                 label_rkey = EXCLUDED.label_rkey, attempts = 0,
                 next_attempt_at = clock_timestamp(), last_error = NULL,
                 updated_at = clock_timestamp()",
        )
        .bind(labeler_id)
        .bind(uri)
        .bind(val)
        .bind(cts)
        .bind(exp)
        .bind(label_rkey)
        .execute(conn)
        .await?;
        Ok(())
    } else {
        unwant(conn, labeler_id, uri, val, cts, label_rkey).await
    }
}

/// The in-space copy of `val` on `uri`, if there ever was one, is no longer
/// wanted: the label record `label_rkey` negates or restricts it. Unlike
/// [`note`] it asks for no community, so it also holds for one no longer
/// listed.
///
/// # Errors
///
/// A database error.
pub async fn unwant(
    conn: &mut PgConnection,
    labeler_id: i64,
    uri: &str,
    val: &str,
    cts: DateTime<Utc>,
    label_rkey: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE umbrae_space_label
         SET wanted = false, cts = $4, label_rkey = $5, attempts = 0,
             next_attempt_at = clock_timestamp(), last_error = NULL,
             updated_at = clock_timestamp()
         WHERE labeler_id = $1 AND subject = $2 AND val = $3",
    )
    .bind(labeler_id)
    .bind(uri)
    .bind(val)
    .bind(cts)
    .bind(label_rkey)
    .execute(conn)
    .await?;
    Ok(())
}

/// No in-space copy on any of `subjects` is wanted any more (their community
/// was taken off labeler `labeler_id`'s list); the labels themselves stand.
///
/// # Errors
///
/// A database error.
pub async fn unwant_all(
    conn: &mut PgConnection,
    labeler_id: i64,
    subjects: &[String],
) -> Result<(), sqlx::Error> {
    if subjects.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE umbrae_space_label
         SET wanted = false, attempts = 0, next_attempt_at = clock_timestamp(),
             last_error = NULL, updated_at = clock_timestamp()
         WHERE labeler_id = $1 AND subject = ANY($2) AND wanted",
    )
    .bind(labeler_id)
    .bind(subjects)
    .execute(conn)
    .await?;
    Ok(())
}

/// The in-space copies on `subjects` are wanted again (their community was put
/// back on labeler `labeler_id`'s list) where the label record that last set
/// them still applies the value, to everyone.
///
/// # Errors
///
/// A database error.
pub async fn want_again(
    conn: &mut PgConnection,
    labeler_id: i64,
    subjects: &[String],
) -> Result<(), sqlx::Error> {
    if subjects.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE umbrae_space_label s
         SET wanted = true, attempts = 0, next_attempt_at = clock_timestamp(),
             last_error = NULL, updated_at = clock_timestamp()
         FROM umbrae_record r
         WHERE s.labeler_id = $1 AND s.subject = ANY($2) AND NOT s.wanted
           AND (s.exp IS NULL OR s.exp > clock_timestamp())
           AND r.labeler_id = s.labeler_id AND r.collection = $3 AND r.rkey = s.label_rkey
           AND r.value IS NOT NULL
           AND r.value->'neg' IS DISTINCT FROM 'true'::jsonb
           AND r.value->'audience' IS NULL",
    )
    .bind(labeler_id)
    .bind(subjects)
    .bind(records::Collection::Label.nsid())
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether labeler `labeler_id` ever had `val` on `uri` in-space: what a
/// reversal is judged by once its community is no longer listed.
///
/// # Errors
///
/// A database error.
pub async fn known(
    conn: &mut PgConnection,
    labeler_id: i64,
    uri: &str,
    val: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM umbrae_space_label
                        WHERE labeler_id = $1 AND subject = $2 AND val = $3)",
    )
    .bind(labeler_id)
    .bind(uri)
    .bind(val)
    .fetch_one(conn)
    .await
}

/// The in-space label record for `val` on `subject`, written by `writer`
/// at `rkey`: `{$type, uri, val, cts, exp?}`, never `neg`, `src` or `sig`.
/// Checked with Umbrae's `validate_space_label` against its own URI; `None`
/// when that refuses it or says the label would never apply.
pub fn record(
    subject: &SpaceRecordUri,
    writer: &str,
    rkey: &str,
    val: &str,
    cts: DateTime<Utc>,
    exp: Option<DateTime<Utc>>,
) -> Option<(SpaceRecordUri, Value)> {
    let mut v = json!({
        "$type": SPACE_LABEL,
        "uri": subject.to_string(),
        "val": val,
        "cts": records::datetime(cts),
    });
    if let Some(e) = exp {
        v["exp"] = Value::String(records::datetime(e));
    }
    let at = subject.space().record(writer, SPACE_LABEL, rkey).ok()?;
    let Ok(Drisl::Map(map)) = to_drisl(&v) else {
        return None;
    };
    let checked = umbrae_lexicons::validate_space_label(&at, &map).ok()?;
    (checked.record() == Some(subject)).then_some((at, v))
}

/// The labeler account's kept OAuth session, as the worker uses it.
pub trait Session: Send + Sync {
    /// The account labeler `labeler_id`'s session is for, when one is held
    /// whose granted scope covers in-space label writes and the
    /// `getCommunity` call. `None` otherwise: nothing is written.
    fn writer(&self, labeler_id: i64) -> Option<String>;

    /// `POST` JSON `body` to `nsid` at the account's PDS. Refused, with no
    /// call, for a `com.atproto.space.*` method while the session's scope
    /// lacks the `space:` grant.
    fn post<'a>(
        &'a self,
        labeler_id: i64,
        nsid: &'a str,
        body: &'a Value,
    ) -> BoxFuture<'a, Result<Answer, OAuthFail>>;

    /// `GET` `nsid` with `query` at the account's PDS, forwarded to the
    /// service `proxy` (`atproto-proxy`).
    fn get<'a>(
        &'a self,
        labeler_id: i64,
        nsid: &'a str,
        query: &'a [(&'a str, &'a str)],
        proxy: &'a str,
    ) -> BoxFuture<'a, Result<Answer, OAuthFail>>;
}

/// One pending row.
#[derive(Debug, Clone)]
struct Row {
    subject: String,
    val: String,
    wanted: bool,
    cts: DateTime<Utc>,
    exp: Option<DateTime<Utc>>,
    record_uri: Option<String>,
    writer: Option<String>,
    attempts: i32,
}

type RowTuple = (
    String,
    String,
    bool,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    Option<String>,
    Option<String>,
    i32,
);

/// The pause after `attempts` failed tries: 30 s, doubled each time, at
/// most an hour.
pub fn backoff(attempts: i32) -> TimeDelta {
    TimeDelta::seconds(i64::from(backoff_secs(attempts)))
}

fn backoff_secs(attempts: i32) -> i32 {
    let n = u32::try_from(attempts.clamp(0, 7)).unwrap_or(0);
    (30_i32 << n).min(3600)
}

/// An answer's error in words: its status and its XRPC error name, never
/// its message or body.
fn answer_why(what: &str, a: &Answer) -> String {
    let name = crate::verification::session::error_name(a);
    if name.is_empty() {
        format!("{what} was answered {}", a.status)
    } else {
        format!("{what} was answered {} {name}", a.status)
    }
}

fn fail_why(f: &OAuthFail) -> String {
    match f {
        OAuthFail::Closed(m) | OAuthFail::Unanswered(m) => m.clone(),
    }
}

/// The app's last answer for a labeler in a community: the account asked
/// about, when, and whether it is named (or why the app could not be
/// asked).
type Named = (String, Instant, Result<bool, String>);

/// What [`Named`] is kept by: the labeler and the community `(app, key)`.
type NamedKey = (i64, String, String);

/// The in-space writer: one pass at a time over every community labeler's
/// and Umbrae twin's due rows.
pub struct Worker {
    pool: PgPool,
    named: Mutex<HashMap<NamedKey, Named>>,
}

impl std::fmt::Debug for Worker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Worker").finish_non_exhaustive()
    }
}

impl Worker {
    /// A worker over `pool`.
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            named: Mutex::default(),
        }
    }

    /// Forget the app's answer for labeler `labeler_id` (a new sign-in or a
    /// retry asks again).
    pub fn forget(&self, labeler_id: i64) {
        self.named
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(id, _, _), _| *id != labeler_id);
    }

    /// Whether the community's app names `writer` as the community's
    /// labeler (`getCommunity.labeler`), asked through the account's PDS and
    /// kept for [`NAMED_TTL`]. `Err` when the app could not be asked.
    async fn names(
        &self,
        session: &dyn Session,
        labeler_id: i64,
        community: &Community,
        writer: &str,
    ) -> Result<bool, String> {
        let key = (labeler_id, community.app.clone(), community.key.clone());
        if let Some((w, at, answer)) = self
            .named
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            && w == writer
            && at.elapsed() < NAMED_TTL
        {
            return answer.clone();
        }
        let query = [("key", community.key.as_str())];
        let answer = match session
            .get(labeler_id, GET_COMMUNITY, &query, &community.app)
            .await
        {
            Ok(a) if (200..300).contains(&a.status) => {
                let v: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
                let same_community = v["community"]["app"].as_str() == Some(community.app.as_str())
                    && v["community"]["key"].as_str() == Some(community.key.as_str());
                Ok(same_community && v["labeler"].as_str() == Some(writer))
            }
            Ok(a) => Err(answer_why("the community's app", &a)),
            Err(f) => Err(fail_why(&f)),
        };
        self.named
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, (writer.to_owned(), Instant::now(), answer.clone()));
        answer
    }

    /// One pass: for each community labeler with due rows, its checks, then
    /// each due row written or deleted. Returns how many rows succeeded.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn run_once(&self, session: &dyn Session) -> Result<usize, sqlx::Error> {
        let labelers: Vec<i64> = sqlx::query_scalar(&format!(
            "SELECT DISTINCT s.labeler_id FROM umbrae_space_label s
             JOIN labeler l ON l.id = s.labeler_id
             WHERE {PENDING_SQL} AND s.next_attempt_at <= clock_timestamp()
               AND (l.umbrae_community_app IS NOT NULL OR l.umbrae_twin_of IS NOT NULL)
               AND l.state <> 'deleted'"
        ))
        .fetch_all(&self.pool)
        .await?;
        let mut done = 0;
        for id in labelers {
            done += self.labeler(session, id).await?;
        }
        Ok(done)
    }

    async fn due(&self, labeler_id: i64) -> Result<Vec<Row>, sqlx::Error> {
        let rows: Vec<RowTuple> = sqlx::query_as(&format!(
            "SELECT subject, val, wanted, cts, exp, record_uri, writer, attempts
             FROM umbrae_space_label
             WHERE labeler_id = $1 AND {PENDING_SQL} AND next_attempt_at <= clock_timestamp()
             ORDER BY next_attempt_at, subject, val LIMIT $2"
        ))
        .bind(labeler_id)
        .bind(BATCH)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(subject, val, wanted, cts, exp, record_uri, writer, attempts)| Row {
                    subject,
                    val,
                    wanted,
                    cts,
                    exp,
                    record_uri,
                    writer,
                    attempts,
                },
            )
            .collect())
    }

    async fn failed(&self, labeler_id: i64, r: &Row, why: &str) -> Result<(), sqlx::Error> {
        tracing::debug!(event = "umbrae_space_label_failed", labeler_id, why = %why);
        sqlx::query(
            "UPDATE umbrae_space_label
             SET attempts = attempts + 1, last_error = $4,
                 next_attempt_at = clock_timestamp() + make_interval(secs => $5)
             WHERE labeler_id = $1 AND subject = $2 AND val = $3",
        )
        .bind(labeler_id)
        .bind(&r.subject)
        .bind(&r.val)
        .bind(why)
        .bind(f64::from(backoff_secs(r.attempts)))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// What is written for `r` now: `Some((uri, cid, writer, exp))`, or
    /// nothing. Only the written side and the try count change: the wanted
    /// side is the label transactions', so a label set meanwhile is still
    /// due afterwards.
    async fn written(
        &self,
        labeler_id: i64,
        r: &Row,
        now: Option<(&str, &str, &str, Option<DateTime<Utc>>)>,
    ) -> Result<(), sqlx::Error> {
        let (uri, cid, writer, exp) = match now {
            Some((u, c, w, e)) => (Some(u), Some(c), Some(w), e),
            None => (None, None, None, None),
        };
        sqlx::query(
            "UPDATE umbrae_space_label
             SET record_uri = $4, record_cid = $5, writer = $6, written_exp = $7,
                 attempts = 0, last_error = NULL, next_attempt_at = clock_timestamp()
             WHERE labeler_id = $1 AND subject = $2 AND val = $3",
        )
        .bind(labeler_id)
        .bind(&r.subject)
        .bind(&r.val)
        .bind(uri)
        .bind(cid)
        .bind(writer)
        .bind(exp)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Note the record about to be written for `r` (`Some((uri, writer))`),
    /// or that none is (`None`). The `written_exp` of a noted record is
    /// `-infinity`, which no label has, so the row stays due: when the
    /// answer never comes, the next pass deletes that record before it
    /// writes another, and no copy is left behind that nothing would remove.
    async fn noted(
        &self,
        labeler_id: i64,
        r: &Row,
        about: Option<(&str, &str)>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE umbrae_space_label
             SET record_uri = $4, record_cid = NULL, writer = $5,
                 written_exp = CASE WHEN $4::text IS NULL THEN NULL
                                    ELSE '-infinity'::timestamptz END
             WHERE labeler_id = $1 AND subject = $2 AND val = $3",
        )
        .bind(labeler_id)
        .bind(&r.subject)
        .bind(&r.val)
        .bind(about.map(|(u, _)| u))
        .bind(about.map(|(_, w)| w))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn labeler(&self, session: &dyn Session, labeler_id: i64) -> Result<usize, sqlx::Error> {
        let rows = self.due(labeler_id).await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut conn = self.pool.acquire().await?;
        // A community labeler's one community, or the communities listed
        // for an Umbrae twin.
        let homes = super::community::homes(&mut conn, labeler_id).await?;
        let refused = super::community::gate(&mut conn, labeler_id)
            .await?
            .err()
            .map(|e| e.to_string());
        drop(conn);
        let writer = session.writer(labeler_id);
        let mut done = 0;
        for r in &rows {
            // A delete needs the session alone (module docs).
            if r.wanted
                && let Some(why) = &refused
            {
                self.failed(labeler_id, r, why).await?;
                continue;
            }
            let Some(writer) = &writer else {
                self.failed(labeler_id, r, NO_SESSION).await?;
                continue;
            };
            let subject = if r.wanted {
                match self.place(session, labeler_id, &homes, writer, r).await {
                    Ok(s) => Some(s),
                    Err(why) => {
                        self.failed(labeler_id, r, &why).await?;
                        continue;
                    }
                }
            } else {
                None
            };
            match self
                .one(session, labeler_id, subject.as_ref(), writer, r)
                .await?
            {
                Ok(()) => done += 1,
                Err(why) => self.failed(labeler_id, r, &why).await?,
            }
        }
        Ok(done)
    }

    /// Where wanted row `r` is written: its subject in the Umbrae of the one
    /// of `homes` that holds it, whose app must name `writer`. `Err` with
    /// why nothing may be written.
    async fn place(
        &self,
        session: &dyn Session,
        labeler_id: i64,
        homes: &[Community],
        writer: &str,
        r: &Row,
    ) -> Result<SpaceRecordUri, String> {
        let Some((community, subject)) = homes
            .iter()
            .find_map(|c| home(&r.subject, c).map(|s| (c, s)))
        else {
            return Err("the post is in no community this labeler writes in".to_owned());
        };
        match self.names(session, labeler_id, community, writer).await {
            Ok(true) => Ok(subject),
            Ok(false) => Err(format!(
                "the community's app does not name {writer} as the community's labeler, so \
                 nothing is written into community posts"
            )),
            Err(why) => Err(format!("the community's app could not be asked ({why})")),
        }
    }

    /// Delete the written record `uri` by `writer` (who must be the
    /// session's account). A record already gone counts as deleted.
    async fn delete(
        &self,
        session: &dyn Session,
        labeler_id: i64,
        current: &str,
        uri: &str,
        writer: &str,
    ) -> Result<(), String> {
        if writer != current {
            return Err(format!(
                "this label was written by {writer}; sign in as that account to remove it"
            ));
        }
        let parsed = SpaceRecordUri::parse(uri).map_err(|_| "not a record URI".to_owned())?;
        let body = json!({
            "space": parsed.space().to_string(),
            "repo": writer,
            "collection": parsed.collection(),
            "rkey": parsed.rkey(),
        });
        match session.post(labeler_id, DELETE_RECORD, &body).await {
            Ok(a) if (200..300).contains(&a.status) => Ok(()),
            Ok(a) if crate::verification::session::error_name(&a) == "RecordNotFound" => Ok(()),
            Ok(a) => Err(answer_why("the delete", &a)),
            Err(f) => Err(fail_why(&f)),
        }
    }

    /// Write or delete row `r`, `subject` ([`Worker::place`]) the post of a
    /// wanted one.
    async fn one(
        &self,
        session: &dyn Session,
        labeler_id: i64,
        subject: Option<&SpaceRecordUri>,
        writer: &str,
        r: &Row,
    ) -> Result<Result<(), String>, sqlx::Error> {
        // A record written with another `exp`, or no longer wanted, goes
        // first.
        if let (Some(uri), Some(by)) = (&r.record_uri, &r.writer) {
            if let Err(why) = self.delete(session, labeler_id, writer, uri, by).await {
                return Ok(Err(why));
            }
            if !r.wanted {
                self.written(labeler_id, r, None).await?;
                return Ok(Ok(()));
            }
            self.noted(labeler_id, r, None).await?;
        }
        let Some(subject) = subject else {
            return Ok(Ok(()));
        };
        let seq = i64::from(rand_clock());
        let rkey = records::tid(Utc::now(), seq);
        let Some((at, value)) = record(subject, writer, &rkey, &r.val, r.cts, r.exp) else {
            return Ok(Err("Umbrae's rules refuse the label record".to_owned()));
        };
        let body = json!({
            "space": subject.space().to_string(),
            "repo": writer,
            "collection": SPACE_LABEL,
            "rkey": rkey,
            "record": value,
        });
        self.noted(labeler_id, r, Some((&at.to_string(), writer)))
            .await?;
        match session.post(labeler_id, CREATE_RECORD, &body).await {
            Ok(a) if (200..300).contains(&a.status) => {
                let v: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
                let uri = v["uri"]
                    .as_str()
                    .map_or_else(|| at.to_string(), str::to_owned);
                let cid = v["cid"].as_str().unwrap_or_default().to_owned();
                self.written(
                    labeler_id,
                    r,
                    Some((uri.as_str(), cid.as_str(), writer, r.exp)),
                )
                .await?;
                tracing::debug!(event = "umbrae_space_label_written", labeler_id);
                Ok(Ok(()))
            }
            Ok(a) => {
                // Refused: nothing was written. A 5xx may follow a write.
                if (400..500).contains(&a.status) {
                    self.noted(labeler_id, r, None).await?;
                }
                Ok(Err(answer_why("the write", &a)))
            }
            Err(f) => {
                // Not sent at all.
                if matches!(f, OAuthFail::Closed(_)) {
                    self.noted(labeler_id, r, None).await?;
                }
                Ok(Err(fail_why(&f)))
            }
        }
    }

    /// Run passes every `every` until `stop` is set.
    pub async fn run(
        self: std::sync::Arc<Self>,
        session: std::sync::Arc<dyn Session>,
        every: Duration,
        stop: crate::outside::Stop,
    ) {
        loop {
            tokio::select! {
                () = stop.stopped() => return,
                () = tokio::time::sleep(every) => {}
            }
            if let Err(e) = self.run_once(&*session).await {
                tracing::debug!(event = "umbrae_space_label_pass_failed", error = %crate::error::Error::from(e));
            }
        }
    }
}

/// A random TID clock id (0 to 1023).
fn rand_clock() -> u16 {
    let b = proto_blue::crypto::random_bytes(2);
    ((u16::from(b[0]) << 8) | u16::from(b[1])) & 1023
}

/// Labeler `labeler_id`'s in-space state, as the Overview shows it: how
/// many labels are written, how many wait, and the latest failure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    /// Labels written in community posts now.
    pub written: i64,
    /// Rows still to write or delete.
    pub waiting: i64,
    /// The latest failure, if any row has one.
    pub problem: Option<String>,
}

/// [`Summary`] of labeler `labeler_id`.
///
/// # Errors
///
/// A database error.
pub async fn summary(conn: &mut PgConnection, labeler_id: i64) -> Result<Summary, sqlx::Error> {
    let (written, waiting): (i64, i64) = sqlx::query_as(&format!(
        "SELECT count(*) FILTER (WHERE record_uri IS NOT NULL
                                   AND written_exp IS DISTINCT FROM '-infinity'),
                count(*) FILTER (WHERE {PENDING_SQL})
         FROM umbrae_space_label WHERE labeler_id = $1"
    ))
    .bind(labeler_id)
    .fetch_one(&mut *conn)
    .await?;
    let problem: Option<String> = sqlx::query_scalar(&format!(
        "SELECT last_error FROM umbrae_space_label
         WHERE labeler_id = $1 AND {PENDING_SQL} AND last_error IS NOT NULL
         ORDER BY updated_at DESC, next_attempt_at DESC LIMIT 1"
    ))
    .bind(labeler_id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(Summary {
        written,
        waiting,
        problem,
    })
}

/// Make every waiting row of labeler `labeler_id` due now (the Overview's
/// retry, and a new sign-in). Returns how many.
///
/// # Errors
///
/// A database error.
pub async fn retry_now(pool: &PgPool, labeler_id: i64) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(&format!(
        "UPDATE umbrae_space_label SET next_attempt_at = clock_timestamp(), attempts = 0
         WHERE labeler_id = $1 AND {PENDING_SQL}"
    ))
    .bind(labeler_id)
    .execute(pool)
    .await?
    .rows_affected())
}
