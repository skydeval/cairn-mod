//! The openings log: who on the moderation team opened which kryphocron post
//! or Umbrae post, and when.
//!
//! **An opening.** A screen drew the content of an open post for a member: its
//! text, a link card, or an image or video. Only what the finished page draws
//! counts ([`show`]), not what a screen read to build it. A public post is
//! never logged, and an entry holds no post content.
//!
//! **When it is on.** While two or more people are on the moderation team,
//! asked in the insert itself. Down to one, it stops and keeps what is there.
//!
//! **Repeats write nothing.** A `case` entry covers its post for [`CASE_HOURS`],
//! and any entry covers a later `list` or `image` one for [`GLANCE_HOURS`]. Both
//! count from the entry's own time and never move.
//!
//! **The order.** An entry is written on the connection the screen holds,
//! outside any transaction, before the answer leaves. A failed write fails the
//! request, so no post is shown unlogged. It waits for no lock: the table has no
//! foreign key and no unique key but its own identity. Two requests at once may
//! write two entries.
//!
//! **The table.** `post_opening`, which this module alone reads and writes. It is
//! outside the hash chains, so `cairn verify` does not cover it: the owner may
//! edit, delete and clear it. A deleted account's entries stay, as events do.

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use super::opened::{filed_sql, is_guarded, report_sql};
use super::subject::umbrae_uri::normalize_stored;

/// How long a `case` entry covers its post for the same member's `case`.
const CASE_HOURS: i32 = 1;
/// How long any entry covers its post for the same member's `list` and `image`.
const GLANCE_HOURS: i32 = 24;

/// Two or more people are on the moderation team: the people who may read
/// these posts, the owner included and a disabled member not.
const TEAM_OF_TWO: &str = "(SELECT count(*) FROM (SELECT DISTINCT did FROM member_effective
          WHERE labeler_kind = 'moderation' LIMIT 2) t) = 2";

/// How a member opened a post.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// A case, report, subject or thread screen.
    Case,
    /// The summary in a list.
    List,
    /// An image or video asked for with no screen before it.
    Image,
}

impl How {
    /// Every way, in the order the log's form lists them.
    pub const ALL: [Self; 3] = [Self::Case, Self::List, Self::Image];

    /// The column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Case => "case",
            Self::List => "list",
            Self::Image => "image",
        }
    }

    /// A column value.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|h| h.as_str() == s)
    }
}

/// The insert of one entry per row of `posts` (a FROM item with the column
/// `u.uri`), unless an entry meeting `covers` is recent. Binds: `$1` the
/// member, `$3` how, `$4` the hours, `$5` the event viewed.
fn insert_sql(posts: &str, covers: &str) -> String {
    format!(
        "INSERT INTO post_opening (member_did, uri, event_id, how, own_report)
         SELECT $1, u.uri, {}, $3, {}
         FROM {posts}
         WHERE {TEAM_OF_TWO}
           AND NOT EXISTS (SELECT 1 FROM post_opening p
                WHERE p.member_did = $1 AND {covers}
                  AND p.opened_at > clock_timestamp() - make_interval(hours => $4))",
        report_sql("u.uri", "$5"),
        filed_sql("u.uri", "$1"),
    )
}

/// Log that a page drew the content of `posts` for `member`, on a screen
/// about the event `viewed` when it is a report's. Public posts are left out,
/// and with none left there is no statement.
///
/// # Errors
///
/// A database error: the caller must not show the posts.
pub async fn show(
    conn: &mut PgConnection,
    member: &str,
    how: How,
    viewed: Option<i64>,
    posts: Vec<String>,
) -> Result<(), sqlx::Error> {
    let posts: Vec<String> = posts
        .iter()
        .map(|p| normalize_stored(p).into_owned())
        .filter(|p| is_guarded(p))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if posts.is_empty() {
        return Ok(());
    }
    let hours = match how {
        How::Case => CASE_HOURS,
        How::List | How::Image => GLANCE_HOURS,
    };
    sqlx::query(&insert_sql(
        "unnest($2::text[]) AS u(uri)",
        "p.uri = u.uri AND (p.how = 'case' OR $3 <> 'case')",
    ))
    .bind(member)
    .bind(&posts)
    .bind(how.as_str())
    .bind(hours)
    .bind(viewed)
    .execute(conn)
    .await?;
    Ok(())
}

/// Log that `member` asked for an image or video that the open `posts` name,
/// newest first: one entry, for the first, unless the member has a recent one
/// for any of them.
///
/// # Errors
///
/// A database error: the caller must not serve the media.
pub async fn image(
    conn: &mut PgConnection,
    member: &str,
    posts: &[String],
) -> Result<(), sqlx::Error> {
    let posts: Vec<String> = posts
        .iter()
        .map(|p| normalize_stored(p).into_owned())
        .collect();
    if posts.is_empty() {
        return Ok(());
    }
    sqlx::query(&insert_sql(
        "(SELECT ($2::text[])[1] AS uri) u",
        "p.uri = ANY ($2::text[])",
    ))
    .bind(member)
    .bind(&posts)
    .bind(How::Image.as_str())
    .bind(GLANCE_HOURS)
    .bind(None::<i64>)
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether the log is being written: two or more people are on the
/// moderation team.
///
/// # Errors
///
/// A database error.
pub async fn is_on(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(&format!("SELECT {TEAM_OF_TWO}"))
        .fetch_one(conn)
        .await
}

/// Which entries to read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// This member's.
    pub member: Option<String>,
    /// Only those whose member filed a report that opened the post.
    pub filed: bool,
    /// The `list` entries too.
    pub lists: bool,
    /// From this time.
    pub from: Option<DateTime<Utc>>,
    /// Before this time.
    pub until: Option<DateTime<Utc>>,
}

/// The filter as SQL, on [`Filter`]'s binds `$1` to `$4`; `lists` apart.
const MATCHES: &str = "($1::text IS NULL OR o.member_did = $1) AND (NOT $2 OR o.own_report)
           AND ($3::timestamptz IS NULL OR o.opened_at >= $3)
           AND ($4::timestamptz IS NULL OR o.opened_at < $4)";

/// One entry.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Entry {
    /// Its id.
    pub id: i64,
    /// When the post was opened.
    pub opened_at: DateTime<Utc>,
    /// The member's DID.
    pub member_did: String,
    /// The post.
    pub uri: String,
    /// The event of the report that opened it.
    pub event_id: Option<i64>,
    /// That event's report, while cairn still holds it.
    pub report_id: Option<i64>,
    /// The labeler that report is on.
    pub report_labeler: Option<i64>,
    /// `case`, `list` or `image`.
    pub how: String,
    /// The member filed a report that opened the post.
    pub own_report: bool,
    /// The note.
    pub note: String,
    /// When it was last edited.
    pub edited_at: Option<DateTime<Utc>>,
}

const ENTRY: &str = "SELECT o.id, o.opened_at, o.member_did, o.uri, o.event_id, r.id AS report_id,
                r.labeler_id AS report_labeler, o.how, o.own_report, o.note, o.edited_at
         FROM post_opening o LEFT JOIN report r ON r.event_id = o.event_id";

/// How many entries match: those that are not `list` ones, and the `list`
/// ones. [`Filter::lists`] is not read.
///
/// # Errors
///
/// A database error.
pub async fn count(conn: &mut PgConnection, f: &Filter) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT count(*) FILTER (WHERE o.how <> 'list'), count(*) FILTER (WHERE o.how = 'list')
         FROM post_opening o WHERE {MATCHES}"
    ))
    .bind(&f.member)
    .bind(f.filed)
    .bind(f.from)
    .bind(f.until)
    .fetch_one(conn)
    .await
}

/// The entries that match, newest first: at most `limit`, those after `after`
/// (an entry's time and id) when given.
///
/// # Errors
///
/// A database error.
pub async fn read(
    conn: &mut PgConnection,
    f: &Filter,
    after: Option<(DateTime<Utc>, i64)>,
    limit: i64,
) -> Result<Vec<Entry>, sqlx::Error> {
    sqlx::query_as(&format!(
        "{ENTRY}
         WHERE {MATCHES} AND ($5 OR o.how <> 'list')
           AND ($6::timestamptz IS NULL OR (o.opened_at, o.id) < ($6, $7))
         ORDER BY o.opened_at DESC, o.id DESC LIMIT $8"
    ))
    .bind(&f.member)
    .bind(f.filed)
    .bind(f.from)
    .bind(f.until)
    .bind(f.lists)
    .bind(after.map(|a| a.0))
    .bind(after.map(|a| a.1))
    .bind(limit)
    .fetch_all(conn)
    .await
}

/// The members with an entry, by DID.
///
/// # Errors
///
/// A database error.
pub async fn members(conn: &mut PgConnection) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT DISTINCT member_did FROM post_opening ORDER BY 1")
        .fetch_all(conn)
        .await
}

/// One entry, by its id.
///
/// # Errors
///
/// A database error.
pub async fn get(conn: &mut PgConnection, id: i64) -> Result<Option<Entry>, sqlx::Error> {
    sqlx::query_as(&format!("{ENTRY} WHERE o.id = $1"))
        .bind(id)
        .fetch_optional(conn)
        .await
}

/// What an edit sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    /// When.
    pub opened_at: DateTime<Utc>,
    /// The member's DID.
    pub member_did: String,
    /// The post.
    pub uri: String,
    /// The event of the report.
    pub event_id: Option<i64>,
    /// How.
    pub how: How,
    /// The member filed a report that opened the post.
    pub own_report: bool,
    /// The note.
    pub note: String,
}

/// Edit an entry; false when it is gone.
///
/// # Errors
///
/// A database error.
pub async fn edit(conn: &mut PgConnection, id: i64, e: &Edit) -> Result<bool, sqlx::Error> {
    let n = sqlx::query(
        "UPDATE post_opening SET opened_at = $2, member_did = $3, uri = $4, event_id = $5,
             how = $6, own_report = $7, note = $8, edited_at = clock_timestamp()
         WHERE id = $1",
    )
    .bind(id)
    .bind(e.opened_at)
    .bind(&e.member_did)
    .bind(normalize_stored(&e.uri).as_ref())
    .bind(e.event_id)
    .bind(e.how.as_str())
    .bind(e.own_report)
    .bind(&e.note)
    .execute(conn)
    .await?;
    Ok(n.rows_affected() > 0)
}

/// Delete an entry; false when it is gone.
///
/// # Errors
///
/// A database error.
pub async fn delete(conn: &mut PgConnection, id: i64) -> Result<bool, sqlx::Error> {
    let n = sqlx::query("DELETE FROM post_opening WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(n.rows_affected() > 0)
}

/// How many entries a clear would delete (every one, or those from before
/// `before`), and the newest id among them.
///
/// # Errors
///
/// A database error.
pub async fn to_clear(
    conn: &mut PgConnection,
    before: Option<DateTime<Utc>>,
) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as(
        "SELECT count(*), coalesce(max(id), 0) FROM post_opening
         WHERE $1::timestamptz IS NULL OR opened_at < $1",
    )
    .bind(before)
    .fetch_one(conn)
    .await
}

/// Delete the entries [`to_clear`] counted, and none written after
/// `newest`. Returns how many went.
///
/// # Errors
///
/// A database error.
pub async fn clear(
    conn: &mut PgConnection,
    before: Option<DateTime<Utc>>,
    newest: i64,
) -> Result<u64, sqlx::Error> {
    let n = sqlx::query(
        "DELETE FROM post_opening
         WHERE id <= $2 AND ($1::timestamptz IS NULL OR opened_at < $1)",
    )
    .bind(before)
    .bind(newest)
    .execute(conn)
    .await?;
    Ok(n.rows_affected())
}
