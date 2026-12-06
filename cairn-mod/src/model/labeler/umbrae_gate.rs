//! The questions shared code asks about Umbrae labelers, in every build.
//!
//! Umbrae labelers are the `umbrae` cargo feature (`crate::umbrae_labeler`,
//! which exists only with it). The schema and the config keys are the same
//! in every build, so a build without the feature can meet a database that
//! a build with it wrote, Umbrae labelers included. Such a build fails
//! closed: it treats an Umbrae labeler's row as absent ([`loadable`]), so
//! the registry never holds one, and nothing that reads labelers through
//! it can show, serve or route to one. It also refuses `[umbrae] enabled =
//! true` at config load (exit 78).
//!
//! Code shared by both builds asks here and never names the feature
//! itself. Each function that reaches `crate::umbrae_labeler` does so only
//! in a build with the feature; without it, the Umbrae branch it stands for
//! cannot be reached (no Umbrae labeler loads, so
//! [`crate::model::labels::Labelers::umbrae_id`] is always `None`), and it
//! refuses rather than write anything.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use super::registry::Labeler;
use crate::db::txn::OrderedTx;
use crate::error::XrpcError;
use crate::model::events::{Event, Written};
use crate::model::labels::LabelError;

/// Whether this build supports Umbrae labelers (the `umbrae` feature).
pub const SUPPORTED: bool = cfg!(feature = "umbrae");

/// Whether `labeler` is an Umbrae labeler.
pub fn is_umbrae(labeler: &Labeler) -> bool {
    labeler.umbrae_id.is_some()
}

/// Whether this build may load a labeler row whose `labeler.umbrae_id` is
/// `umbrae_id`: every public labeler, and an Umbrae labeler only when the
/// build supports them. A row this refuses is treated as no row at all.
pub fn loadable(umbrae_id: Option<&str>) -> bool {
    umbrae_id.is_none() || SUPPORTED
}

/// Labeler `labeler_id`'s Umbrae id as the database holds it, in every
/// build (`None` for a public labeler or no labeler). Checks that must hold
/// even for a row this build does not load (no notification for an Umbrae
/// labeler, no scheduled takedown) read it here.
///
/// # Errors
///
/// A database error.
pub async fn umbrae_id_of(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Option<String>, sqlx::Error> {
    Ok(
        sqlx::query_scalar::<_, Option<String>>("SELECT umbrae_id FROM labeler WHERE id = $1")
            .bind(labeler_id)
            .fetch_optional(conn)
            .await?
            .flatten(),
    )
}

/// A new Umbrae id for a labeler on cairn host `host` (`[service]
/// public_url`'s authority): `did:web:<host>:labeler:<r>`, the host's port
/// written `%3A`, and `<r>` 26 lowercase base32 characters from 128 random
/// bits, unrelated to the labeler's row, so it shows neither how many
/// labelers exist nor their order.
pub fn new_umbrae_id(host: &str) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let bytes = proto_blue::crypto::random_bytes(16);
    let mut r = String::with_capacity(26);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            r.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        r.push(char::from(ALPHABET[((acc << (5 - bits)) & 31) as usize]));
    }
    format!("did:web:{}:labeler:{r}", host.replace(':', "%3A"))
}

/// Whether `did` has the shape of an Umbrae id (`did:web:…:labeler:…`),
/// which no public identity may take, so a public `src` never equals one.
pub fn umbrae_shaped(did: &str) -> bool {
    did.strip_prefix("did:web:")
        .and_then(|rest| rest.split_once(":labeler:"))
        .is_some()
}

/// The policy of a new community labeler whose Umbrae id is `umbrae_id`,
/// serving the Umbrae community `{app, key}`: a managedspace policy naming
/// `app`, as its policy object, checked by Umbrae's rules
/// (`umbrae_labeler::community::check`) before it is returned.
///
/// # Errors
///
/// What is wrong, in words for the form: the app or key Umbrae's rules
/// refuse, or a policy that fails the check; in a build without Umbrae
/// support, always.
pub fn community_policy(
    umbrae_id: &str,
    app: &str,
    key: &str,
) -> Result<serde_json::Value, String> {
    #[cfg(feature = "umbrae")]
    {
        use crate::umbrae_labeler::community::{self, Community};
        community::community_ref(app, key).map_err(|e| e.to_string())?;
        let policy = community::policy_for(app);
        let c = Community {
            app: app.to_owned(),
            key: key.to_owned(),
        };
        community::check(umbrae_id, &c, &policy).map_err(|e| e.to_string())?;
        Ok(policy)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (umbrae_id, app, key);
        Err("This build has no Umbrae support.".to_owned())
    }
}

/// The community a community labeler serves, `(app, key)`: `None` for any
/// other labeler.
///
/// # Errors
///
/// A database error.
pub async fn community_of(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Option<(String, String)>, sqlx::Error> {
    let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT umbrae_community_app, umbrae_community_key FROM labeler WHERE id = $1",
    )
    .bind(labeler_id)
    .fetch_optional(conn)
    .await?;
    Ok(match row {
        Some((Some(app), Some(key))) => Some((app, key)),
        _ => None,
    })
}

/// The SQL test that labeler `alias` (a `labeler` row) is one this build
/// treats as absent: an Umbrae labeler in a build without Umbrae support,
/// nothing in a build with it.
pub fn unloadable_sql(alias: &str) -> String {
    if SUPPORTED {
        "false".to_owned()
    } else {
        format!("{alias}.umbrae_id IS NOT NULL")
    }
}

/// The visibility rule as SQL, for list queries: labeler `alias` (a
/// `labeler` row) is seen by the member whose DID is the parameter `did`
/// (such as `$1`). A public labeler is seen by everyone. An Umbrae labeler
/// is seen only by an enabled member with an instance role, or with an
/// enabled assignment on it (on its parent, for an Umbrae twin); a retired
/// one stays seen, so its history does. In a build without Umbrae support
/// nobody sees one.
pub fn sees_sql(alias: &str, did: &str) -> String {
    if SUPPORTED {
        format!(
            "({alias}.umbrae_id IS NULL OR EXISTS (
                 SELECT 1 FROM member sees_m
                 WHERE sees_m.did = {did} AND NOT sees_m.disabled
                   AND (sees_m.instance_role_id IS NOT NULL
                        OR EXISTS (SELECT 1 FROM member_role sees_mr
                                   WHERE sees_mr.member_did = sees_m.did
                                     AND sees_mr.labeler_id
                                         = coalesce({alias}.umbrae_twin_of, {alias}.id)
                                     AND sees_mr.role_id IS NOT NULL
                                     AND NOT sees_mr.disabled))))"
        )
    } else {
        format!("({alias}.umbrae_id IS NULL)")
    }
}

/// [`sees_sql`] pushed onto `qb`, with `did` bound.
pub fn push_sees(qb: &mut sqlx::QueryBuilder<'_, sqlx::Postgres>, alias: &str, did: &str) {
    // A character no SQL here holds stands for the bind.
    let text = sees_sql(alias, "\u{1}");
    match text.split_once('\u{1}') {
        Some((before, after)) => {
            qb.push(before).push_bind(did.to_owned()).push(after);
        }
        None => {
            qb.push(&text);
        }
    }
}

/// Whether the member `did` sees labeler `labeler_id` ([`sees_sql`]): always
/// for a public labeler, and for an id no labeler has (which every surface
/// already answers as unknown).
///
/// # Errors
///
/// A database error.
pub async fn sees(
    conn: &mut PgConnection,
    did: &str,
    labeler_id: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT NOT EXISTS (SELECT 1 FROM labeler l WHERE l.id = $2 AND NOT {})",
        sees_sql("l", "$1")
    ))
    .bind(did)
    .bind(labeler_id)
    .fetch_one(conn)
    .await
}

/// The ids of every labeler the member `did` sees ([`sees_sql`]).
///
/// # Errors
///
/// A database error.
pub async fn seen_ids(
    conn: &mut PgConnection,
    did: &str,
) -> Result<std::collections::HashSet<i64>, sqlx::Error> {
    let ids: Vec<i64> = sqlx::query_scalar(&format!(
        "SELECT l.id FROM labeler l WHERE {}",
        sees_sql("l", "$1")
    ))
    .bind(did)
    .fetch_all(conn)
    .await?;
    Ok(ids.into_iter().collect())
}

/// The level of a log line about labeler work: `DEBUG` for an Umbrae
/// labeler's, `normal` otherwise. An Umbrae line names the labeler by its
/// numeric id only: never its Umbrae id, a record value, an audience's
/// members or an Umbrae post's URI.
pub fn level(umbrae: bool, normal: tracing::Level) -> tracing::Level {
    if umbrae {
        tracing::Level::DEBUG
    } else {
        normal
    }
}

/// Whether labeler `labeler_id` is an Umbrae labeler, for a log line's
/// level ([`level`]); `false` when the lookup fails, which logs it as a
/// public labeler's line would be (the line itself carries no Umbrae data).
pub async fn is_umbrae_id(pool: &sqlx::PgPool, labeler_id: i64) -> bool {
    match pool.acquire().await {
        Ok(mut c) => umbrae_id_of(&mut c, labeler_id)
            .await
            .ok()
            .flatten()
            .is_some(),
        Err(_) => false,
    }
}

/// A log line at [`level`]: `labeler_log!(umbrae, INFO, field = …, …)`
/// writes the fields at `DEBUG` when `umbrae` holds, at `INFO` otherwise.
#[macro_export]
macro_rules! labeler_log {
    ($umbrae:expr, $normal:ident, $($fields:tt)+) => {
        if $umbrae {
            ::tracing::event!(::tracing::Level::DEBUG, $($fields)+)
        } else {
            ::tracing::event!(::tracing::Level::$normal, $($fields)+)
        }
    };
}

/// `400 UmbraeLabelerCannotTakeDown`.
pub fn cannot_take_down() -> XrpcError {
    XrpcError::bad_request(
        "UmbraeLabelerCannotTakeDown",
        "an Umbrae labeler takes nothing down; flag the subject to a public labeler instead",
    )
}

/// `400 UmbraeLabelerNoEmail`.
pub fn no_email() -> XrpcError {
    XrpcError::bad_request("UmbraeLabelerNoEmail", "an Umbrae labeler sends no email")
}

/// `400 UmbraeLabelerUnsupported`.
pub fn unsupported() -> XrpcError {
    XrpcError::bad_request(
        "UmbraeLabelerUnsupported",
        "this action is not available on an Umbrae labeler",
    )
}

/// `400 UnknownAudience`.
pub fn unknown_audience() -> XrpcError {
    XrpcError::bad_request(
        "UnknownAudience",
        "the audience is not one of this labeler's audiences",
    )
}

/// The refusal of an audience on a public labeler's label.
pub fn audience_not_umbrae() -> XrpcError {
    XrpcError::invalid_request("an audience applies only to an Umbrae labeler's labels")
}

/// `400 UmbraePostUriInText`.
pub fn umbrae_uri_in_text() -> XrpcError {
    XrpcError::bad_request(
        "UmbraePostUriInText",
        "the text names an Umbrae post, which a public labeler's text must not",
    )
}

/// Whether `text` names an Umbrae post anywhere in it (Umbrae's own
/// test, which errs towards yes). A build without Umbrae support knows of no
/// Umbrae post and finds none.
pub fn contains_umbrae_uri(text: &str) -> bool {
    #[cfg(feature = "umbrae")]
    {
        umbrae_core::uri::contains_space_uri(text)
            || crate::model::subject::umbrae_uri::contains_umbrae_uri(text)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = text;
        false
    }
}

/// The check of text a public labeler stores where public moderators read
/// it through their PDS (an event's comment and tags, a report's reason, a
/// report activity's notes).
///
/// # Errors
///
/// `400 UmbraePostUriInText` when any of `texts` names an Umbrae post.
pub fn check_public_text<'a>(texts: impl IntoIterator<Item = &'a str>) -> Result<(), XrpcError> {
    if texts.into_iter().any(contains_umbrae_uri) {
        Err(umbrae_uri_in_text())
    } else {
        Ok(())
    }
}

/// The verification grant's and revocation's check of their acting labeler:
/// an Umbrae labeler verifies no one, before any write or outside call.
///
/// # Errors
///
/// `400 UmbraeLabelerUnsupported` for an Umbrae labeler.
pub fn refuse_verification(acting: &Labeler) -> Result<(), XrpcError> {
    if is_umbrae(acting) {
        Err(unsupported())
    } else {
        Ok(())
    }
}

/// Whether an Umbrae labeler may emit `ev` (`Intake::emit`'s first step):
/// no takedown, email, chat, age assurance or kryphocron post.
///
/// # Errors
///
/// The refusal; in a build without Umbrae support, always (no Umbrae
/// labeler can be reached there).
pub fn admit_event(ev: &Event) -> Result<(), XrpcError> {
    #[cfg(feature = "umbrae")]
    {
        crate::umbrae_labeler::refuse::event(ev)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = ev;
        Err(unsupported())
    }
}

/// What an Umbrae labeler is on the Umbrae layer, for its refusals: whether
/// it is a moderation labeler's Umbrae twin, and the communities `(app,
/// key)` whose app names it, where its `!takedown` counts as the
/// community's (a community labeler's one community, or those listed for a
/// twin).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layer {
    /// An Umbrae twin: it acts on Umbrae posts and reposts only.
    pub twin: bool,
    /// The communities whose app names it.
    pub communities: Vec<(String, String)>,
}

/// Labeler `labeler_id`'s [`Layer`] (empty for a labeler that is neither a
/// community labeler nor a twin).
///
/// # Errors
///
/// A database error.
pub async fn layer_of(conn: &mut PgConnection, labeler_id: i64) -> Result<Layer, sqlx::Error> {
    if let Some(c) = community_of(&mut *conn, labeler_id).await? {
        return Ok(Layer {
            twin: false,
            communities: vec![c],
        });
    }
    let twin: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM labeler WHERE id = $1 AND umbrae_twin_of IS NOT NULL)",
    )
    .bind(labeler_id)
    .fetch_one(&mut *conn)
    .await?;
    if !twin {
        return Ok(Layer::default());
    }
    let communities: Vec<(String, String)> = sqlx::query_as(
        "SELECT app, key FROM umbrae_twin_community WHERE labeler_id = $1
         ORDER BY created_at, app, key",
    )
    .bind(labeler_id)
    .fetch_all(conn)
    .await?;
    Ok(Layer {
        twin: true,
        communities,
    })
}

/// What a moderator is told when an Umbrae post or repost is opened on a
/// moderation labeler whose Umbrae layer is not on.
pub const NO_UMBRAE_LAYER: &str = "Turn on this labeler's Umbrae layer to moderate Umbrae posts";

/// `400 SubjectOutOfScope` with [`NO_UMBRAE_LAYER`].
pub fn no_umbrae_layer() -> XrpcError {
    XrpcError::bad_request("SubjectOutOfScope", NO_UMBRAE_LAYER)
}

/// Which labeler row carries out a labeler's work on a subject
/// ([`acting_for`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acting {
    /// The labeler itself.
    Same,
    /// Its other layer: a moderation labeler's Umbrae layer for an Umbrae
    /// subject, or an Umbrae layer's labeler for any other subject.
    Other(i64),
    /// An Umbrae subject on a moderation labeler whose Umbrae layer is off or
    /// was never turned on: nothing carries it out ([`NO_UMBRAE_LAYER`]).
    NoLayer,
}

impl Acting {
    /// The labeler id that acts, given the one asked about; `None` for
    /// [`Acting::NoLayer`].
    pub fn id(self, asked: i64) -> Option<i64> {
        match self {
            Self::Same => Some(asked),
            Self::Other(id) => Some(id),
            Self::NoLayer => None,
        }
    }
}

/// The labeler row that carries out labeler `labeler_id`'s work on a subject,
/// a record inside an Umbrae (`umbrae_post`) or not. One labeler has three
/// layers and its member never picks between them:
///
/// - a moderation labeler hands an Umbrae subject to its Umbrae layer while
///   that is on, so the event, case and labels are stored on that row and
///   never on the labeler's own (whose public API and label stream never
///   carry an Umbrae subject);
/// - an Umbrae layer hands every other subject back to its labeler, which
///   routes it to its public or Kryphocron identity;
/// - every other labeler acts as itself.
///
/// In a build without Umbrae support no layer exists: always
/// [`Acting::Same`].
///
/// # Errors
///
/// A database error.
pub async fn acting_for(
    conn: &mut PgConnection,
    labeler_id: i64,
    umbrae_post: bool,
) -> Result<Acting, sqlx::Error> {
    if !SUPPORTED {
        return Ok(Acting::Same);
    }
    type Row = (String, bool, Option<i64>, Option<i64>, Option<bool>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT l.kind, l.umbrae_id IS NOT NULL, l.umbrae_twin_of,
                (SELECT t.id FROM labeler t
                 WHERE t.umbrae_twin_of = l.id AND t.state = 'active'),
                (SELECT p.state = 'active' FROM labeler p WHERE p.id = l.umbrae_twin_of)
         FROM labeler l WHERE l.id = $1",
    )
    .bind(labeler_id)
    .fetch_optional(conn)
    .await?;
    let Some((kind, umbrae, twin_of, layer, parent_active)) = row else {
        return Ok(Acting::Same);
    };
    Ok(match (umbrae_post, umbrae, twin_of) {
        (true, false, _) if kind == "moderation" => layer.map_or(Acting::NoLayer, Acting::Other),
        (false, true, Some(parent)) if parent_active == Some(true) => Acting::Other(parent),
        _ => Acting::Same,
    })
}

/// The labeler whose definitions and reasons labeler `labeler_id` uses: its
/// own, or for an Umbrae layer its labeler's.
///
/// # Errors
///
/// A database error.
pub async fn lists_of(conn: &mut PgConnection, labeler_id: i64) -> Result<i64, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, Option<i64>>(
        "SELECT coalesce(umbrae_twin_of, id) FROM labeler WHERE id = $1",
    )
    .bind(labeler_id)
    .fetch_optional(conn)
    .await?
    .flatten()
    .unwrap_or(labeler_id))
}

/// [`admit_event`] for an Umbrae labeler with its [`Layer`]: a permanent
/// takedown (and reversal) of a post in one of its communities' Umbrae is
/// taken, and a twin acts on Umbrae posts and reposts only
/// (`umbrae_labeler::refuse::event_as`).
///
/// # Errors
///
/// As [`admit_event`].
pub fn admit_event_as(ev: &Event, layer: &Layer) -> Result<(), XrpcError> {
    #[cfg(feature = "umbrae")]
    {
        let cs: Vec<crate::umbrae_labeler::community::Community> = layer
            .communities
            .iter()
            .map(|(app, key)| crate::umbrae_labeler::community::Community {
                app: app.clone(),
                key: key.clone(),
            })
            .collect();
        crate::umbrae_labeler::refuse::event_as(ev, &cs, layer.twin)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (ev, layer);
        Err(unsupported())
    }
}

/// Whether labeler `layer` may take `ev`'s subject down: a post or repost
/// in the Umbrae of one of its communities (always `false` in a build
/// without Umbrae support).
pub fn layer_takedown(ev: &Event, layer: &Layer) -> bool {
    layer
        .communities
        .iter()
        .any(|(app, key)| community_takedown(ev, app, key))
}

/// Whether the community labeler of `(app, key)` may take `ev`'s subject
/// down: a post or repost in its community's Umbrae (always `false` in a
/// build without Umbrae support).
pub fn community_takedown(ev: &Event, app: &str, key: &str) -> bool {
    #[cfg(feature = "umbrae")]
    {
        crate::umbrae_labeler::refuse::community_takedown(
            ev,
            &crate::umbrae_labeler::community::Community {
                app: app.to_owned(),
                key: key.to_owned(),
            },
        )
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (ev, app, key);
        false
    }
}

/// The labels of the Umbrae labeler `umbrae_id`'s event `ev`, just written
/// in the same transaction (`umbrae_labeler::store::emit_for_event`).
///
/// # Errors
///
/// As that function; in a build without Umbrae support, always.
pub async fn emit_labels(
    tx: &mut OrderedTx,
    umbrae_id: &str,
    ev: &Event,
    written: &Written,
    audience: Option<&str>,
) -> Result<(), LabelError> {
    #[cfg(feature = "umbrae")]
    {
        crate::umbrae_labeler::store::emit_for_event(tx, umbrae_id, ev, written, audience)
            .await
            .map_err(LabelError::from)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (tx, umbrae_id, ev, written, audience);
        Err(LabelError::Refused(unsupported()))
    }
}

/// One labels-only label of an Umbrae labeler; its record's `seq`
/// (`umbrae_labeler::store::write_label`).
///
/// # Errors
///
/// As that function; in a build without Umbrae support, always.
#[allow(clippy::too_many_arguments)]
pub async fn write_label(
    tx: &mut OrderedTx,
    labeler_id: i64,
    umbrae_id: &str,
    uri: &str,
    val: &str,
    neg: bool,
    now: DateTime<Utc>,
    audience: Option<&str>,
) -> Result<i64, LabelError> {
    #[cfg(feature = "umbrae")]
    {
        crate::umbrae_labeler::store::write_label(
            tx, labeler_id, umbrae_id, uri, val, neg, now, audience,
        )
        .await
        .map_err(LabelError::from)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (tx, labeler_id, umbrae_id, uri, val, neg, now, audience);
        Err(LabelError::Refused(unsupported()))
    }
}

/// Whether `audience` names a live audience of labeler `labeler_id` (always
/// `false` in a build without Umbrae support).
///
/// # Errors
///
/// A database error.
pub async fn audience_live(
    conn: &mut PgConnection,
    labeler_id: i64,
    audience: &str,
) -> Result<bool, sqlx::Error> {
    #[cfg(feature = "umbrae")]
    {
        crate::umbrae_labeler::store::audience_live(conn, labeler_id, audience).await
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (conn, labeler_id, audience);
        Ok(false)
    }
}

/// The live audiences of labeler `labeler_id`, as `(id, name)`, oldest
/// first (none in a build without Umbrae support).
///
/// # Errors
///
/// A database error.
pub async fn audience_choices(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    #[cfg(feature = "umbrae")]
    {
        Ok(crate::umbrae_labeler::store::audiences(conn, labeler_id)
            .await?
            .into_iter()
            .map(|a| {
                let name = a.name.unwrap_or_else(|| format!("Audience {}", a.rkey));
                (a.rkey, name)
            })
            .collect())
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (conn, labeler_id);
        Ok(Vec::new())
    }
}

/// One live audience of an Umbrae labeler, with its members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudienceRow {
    /// Its id (the audience record's rkey).
    pub id: String,
    /// Its name, or `Audience <id>` when it has none.
    pub name: String,
    /// Its members' DIDs.
    pub members: Vec<String>,
}

/// The live audiences of labeler `labeler_id` with their members, oldest
/// first (none in a build without Umbrae support).
///
/// # Errors
///
/// A database error.
pub async fn audience_rows(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Vec<AudienceRow>, sqlx::Error> {
    #[cfg(feature = "umbrae")]
    {
        Ok(crate::umbrae_labeler::store::audiences(conn, labeler_id)
            .await?
            .into_iter()
            .map(|a| AudienceRow {
                name: a.name.unwrap_or_else(|| format!("Audience {}", a.rkey)),
                id: a.rkey,
                members: a.members,
            })
            .collect())
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (conn, labeler_id);
        Ok(Vec::new())
    }
}

/// The Umbrae labeler `labeler_id`'s live `tools.umbrae.labelerReasons`
/// record, as stored (none in a build without Umbrae support, and none for
/// a labeler that has no reasons record).
///
/// # Errors
///
/// A database error.
pub async fn reasons_record(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Option<serde_json::Value>, sqlx::Error> {
    #[cfg(feature = "umbrae")]
    {
        use crate::umbrae_labeler::records::Collection;
        crate::umbrae_labeler::store::live(conn, labeler_id, Collection::Reasons, "self").await
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (conn, labeler_id);
        Ok(None)
    }
}

/// One Umbrae label in force on a subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentLabel {
    /// The value.
    pub val: String,
    /// When it was made (the record's `cts`).
    pub cts: String,
    /// When it expires.
    pub exp: Option<String>,
    /// The audience (an audience record's rkey) that alone may see it.
    pub audience: Option<String>,
}

/// The labels of the Umbrae labeler `labeler_id` in force on `uri` now, by
/// Umbrae's current-label rule, each with its audience, ordered by value
/// (none in a build without Umbrae support).
///
/// # Errors
///
/// A database error, or a stored label that fails its check.
pub async fn current_labels(
    conn: &mut PgConnection,
    labeler_id: i64,
    umbrae_id: &str,
    uri: &str,
) -> Result<Vec<CurrentLabel>, sqlx::Error> {
    #[cfg(feature = "umbrae")]
    {
        use crate::umbrae_labeler::labels;
        let rows = labels::stored(conn, labeler_id, umbrae_id, Some(uri)).await?;
        Ok(labels::current(&rows, Utc::now().timestamp_millis())
            .into_iter()
            .map(|l| CurrentLabel {
                val: l.val.clone(),
                cts: l.cts.clone(),
                exp: l.exp.clone(),
                audience: l.audience.clone(),
            })
            .collect())
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (conn, labeler_id, umbrae_id, uri);
        Ok(Vec::new())
    }
}

/// The values of the Umbrae labeler `labeler_id` in force on `uri`, by
/// Umbrae's current-label rule (none in a build without Umbrae support).
///
/// # Errors
///
/// A database error, or a stored label that fails its check.
pub async fn values_in_force(
    conn: &mut PgConnection,
    labeler_id: i64,
    umbrae_id: &str,
    uri: &str,
) -> Result<Vec<String>, sqlx::Error> {
    #[cfg(feature = "umbrae")]
    {
        crate::umbrae_labeler::store::values_in_force(conn, labeler_id, umbrae_id, uri).await
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (conn, labeler_id, umbrae_id, uri);
        Ok(Vec::new())
    }
}

/// Why rebuilding an Umbrae labeler's singleton records failed.
#[derive(Debug, thiserror::Error)]
pub enum RebuildError {
    /// A record fails Umbrae's rules: the save is refused with this.
    #[error("{0}")]
    Refused(String),
    /// A database or lock-order error.
    #[error(transparent)]
    Tx(#[from] crate::db::txn::TxError),
}

/// After a definition, reason or profile change of labeler `labeler_id`, in
/// its transaction under the chain-tip lock: rebuild an Umbrae labeler's
/// policies and reasons records; and for a moderation labeler with an
/// Umbrae twin (or the twin itself), the twin's policies, reasons and
/// profile records from the parent's. A public labeler without a twin, and
/// every labeler in a build without Umbrae support, has none to rebuild.
///
/// # Errors
///
/// [`RebuildError::Refused`] with the validator's message; a database error.
pub async fn rebuild_lists(
    tx: &mut OrderedTx,
    labeler_id: i64,
    now: DateTime<Utc>,
) -> Result<(), RebuildError> {
    #[cfg(feature = "umbrae")]
    {
        use super::registry::Kind;
        use crate::db::txn::TxError;
        use crate::umbrae_labeler::store::{self, StoreError};
        use crate::umbrae_labeler::twin;
        let map = |e: StoreError| match e {
            StoreError::Db(e) => RebuildError::Tx(TxError::Db(e)),
            StoreError::Order(e) => RebuildError::Tx(TxError::Order(e)),
            other => RebuildError::Refused(other.to_string()),
        };
        let conn = tx.after_chain_tip().map_err(TxError::from)?;
        let row: Option<(Option<String>, String)> =
            sqlx::query_as("SELECT umbrae_id, kind FROM labeler WHERE id = $1")
                .bind(labeler_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(TxError::from)?;
        // The twin of this labeler, or this labeler as a twin: its records
        // follow the parent's.
        let found = match twin::of(&mut *conn, labeler_id).await {
            Ok(Some(t)) => Some(t),
            Ok(None) => twin::of_parent(&mut *conn, labeler_id)
                .await
                .map_err(TxError::from)?,
            Err(e) => return Err(TxError::from(e).into()),
        };
        if let Some(t) = found {
            store::rebuild_lists(tx, t.id, &t.did, Kind::Moderation, now)
                .await
                .map_err(map)?;
            return store::sync_twin_profile(tx, &t, now).await.map_err(map);
        }
        let Some((Some(umbrae_id), kind)) = row else {
            return Ok(());
        };
        let kind = if kind == "labels_only" {
            Kind::LabelsOnly
        } else {
            Kind::Moderation
        };
        store::rebuild_lists(tx, labeler_id, &umbrae_id, kind, now)
            .await
            .map_err(map)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (tx, labeler_id, now);
        Ok(())
    }
}

/// The Umbrae labeler `labeler_id`'s profile, from its profile record
/// (empty in a build without Umbrae support).
///
/// # Errors
///
/// A database error.
pub async fn profile(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<super::profile::Profile, sqlx::Error> {
    #[cfg(feature = "umbrae")]
    {
        use super::profile::{Image, Profile};
        let p = crate::umbrae_labeler::store::profile(conn, labeler_id).await?;
        let image = |i: Option<crate::umbrae_labeler::store::StoredImage>| {
            i.map(|i| Image {
                cid: i.cid,
                mime: i.mime,
                size: i.size,
            })
        };
        Ok(Profile {
            display_name: p.display_name,
            description: p.description,
            avatar: image(p.avatar),
            banner: image(p.banner),
            updated_at: None,
        })
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (conn, labeler_id);
        Ok(super::profile::Profile::default())
    }
}

/// The Umbrae labeler `labeler_id`'s image `which`, its bytes and type, as
/// its profile record names it (none in a build without Umbrae support).
///
/// # Errors
///
/// A database error.
pub async fn profile_image(
    conn: &mut PgConnection,
    labeler_id: i64,
    which: super::profile::Which,
) -> Result<Option<(Vec<u8>, String)>, sqlx::Error> {
    let p = profile(conn, labeler_id).await?;
    match p.image(which) {
        #[cfg(feature = "umbrae")]
        Some(i) => crate::umbrae_labeler::store::image(conn, labeler_id, &i.cid).await,
        #[cfg(not(feature = "umbrae"))]
        Some(_) => Ok(None),
        None => Ok(None),
    }
}

/// At an Umbrae labeler's creation, in its transaction under the chain-tip
/// lock: its first profile record, its display name `name` (left out when
/// it is longer than a profile's display name may be).
///
/// # Errors
///
/// A record that fails Umbrae's rules, refused; a database error; in a
/// build without Umbrae support, always refused.
pub async fn create_profile(
    tx: &mut OrderedTx,
    labeler_id: i64,
    umbrae_id: &str,
    name: &str,
    now: DateTime<Utc>,
) -> Result<(), super::setup::SetupError> {
    #[cfg(feature = "umbrae")]
    {
        use crate::umbrae_labeler::store::{self, ProfileEdit, StoreError};
        let display_name =
            super::profile::checked("display name", name, super::profile::MAX_DISPLAY_NAME)
                .ok()
                .flatten();
        store::save_profile(
            tx,
            labeler_id,
            umbrae_id,
            ProfileEdit::Text {
                display_name: display_name.as_deref(),
                description: None,
            },
            now,
        )
        .await
        .map_err(|e| match e {
            StoreError::Db(e) => super::setup::SetupError::from(e),
            StoreError::Order(e) => super::setup::SetupError::from(e),
            other => super::setup::refused(other.to_string()),
        })
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (tx, labeler_id, umbrae_id, name, now);
        Err(super::setup::refused("This build has no Umbrae support."))
    }
}

/// Save the Umbrae labeler `labeler_id`'s display name and description.
///
/// # Errors
///
/// As `umbrae_labeler::settings::save_profile_text`; in a build without
/// Umbrae support, always refused.
pub async fn save_profile_text(
    pool: &sqlx::PgPool,
    actor: &str,
    labeler_id: i64,
    display_name: &str,
    description: &str,
) -> Result<(), super::setup::SetupError> {
    #[cfg(feature = "umbrae")]
    {
        crate::umbrae_labeler::settings::save_profile_text(
            pool,
            actor,
            labeler_id,
            display_name,
            description,
        )
        .await
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (pool, actor, labeler_id, display_name, description);
        Err(super::setup::refused("This build has no Umbrae support."))
    }
}

/// Save the Umbrae labeler `labeler_id`'s image `which` (`None` removes it).
///
/// # Errors
///
/// As `umbrae_labeler::settings::save_profile_image`; in a build without
/// Umbrae support, always refused.
pub async fn save_profile_image(
    pool: &sqlx::PgPool,
    actor: &str,
    labeler_id: i64,
    which: super::profile::Which,
    bytes: Option<&[u8]>,
) -> Result<(), super::setup::SetupError> {
    #[cfg(feature = "umbrae")]
    {
        crate::umbrae_labeler::settings::save_profile_image(pool, actor, labeler_id, which, bytes)
            .await
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (pool, actor, labeler_id, which, bytes);
        Err(super::setup::refused("This build has no Umbrae support."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A public labeler always loads; an Umbrae labeler only in a build
    /// with the feature.
    #[test]
    fn umbrae_rows_load_only_with_support() {
        assert!(loadable(None));
        assert_eq!(
            loadable(Some(
                "did:web:cairn.example:labeler:aaaaaaaaaaaaaaaaaaaaaaaaaa"
            )),
            cfg!(feature = "umbrae")
        );
    }

    /// An Umbrae id names the host (its port as `%3A`) and 26 random base32
    /// characters, a new one each time; its shape is what a public `did:web`
    /// may not take.
    #[test]
    fn umbrae_ids_are_random_and_reserved_in_shape() {
        let a = new_umbrae_id("cairn.example:8443");
        let r = a
            .strip_prefix("did:web:cairn.example%3A8443:labeler:")
            .unwrap();
        assert_eq!(r.len(), 26);
        assert!(
            r.bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        );
        assert_ne!(a, new_umbrae_id("cairn.example:8443"));
        assert!(umbrae_shaped(&a));
        assert!(umbrae_shaped("did:web:other.example:labeler:x"));
        assert!(!umbrae_shaped("did:web:labeler.example"));
        assert!(!umbrae_shaped("did:plc:labelerzaaaaaaaaaaaaaaaa"));
    }

    /// A build without Umbrae support, on a database where an active
    /// labels-only Umbrae labeler exists, writes nothing for it: the
    /// routing labelers never know it (even when told), so its labels route
    /// nowhere and no `label` row or record is written; its notifications are
    /// still suppressed, read from the row.
    #[cfg(not(feature = "umbrae"))]
    #[crate::testing::cairn_test]
    async fn a_build_without_support_writes_nothing_for_an_umbrae_labeler(pool: sqlx::PgPool) {
        use std::sync::Arc;

        use crate::auth::key::SigningKey;
        use crate::model::label_values::LabelValues;
        use crate::model::labels::Labelers;
        use crate::model::labels::holding::{self, HoldSubject};
        const ID: &str = "did:web:cairn.example:labeler:abcdefghijklmnopqrstuvwxyz";
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by,
                                  activated_at, umbrae_id)
             VALUES ('umbrae', 'Umbrae', 'labels_only', 'active', clock_timestamp(),
                     'operator', clock_timestamp(), $1)
             RETURNING id",
        )
        .bind(ID)
        .fetch_one(&pool)
        .await
        .unwrap();
        let defs = LabelValues::from_toml(
            "[[values]]\nidentifier = \"she-her\"\nseverity = \"inform\"\nblurs = \"none\"\n",
        )
        .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        crate::model::labeler::store::insert_definitions(
            &mut conn,
            id,
            &defs,
            "operator",
            chrono::Utc::now(),
        )
        .await
        .unwrap();
        let k = Arc::new(SigningKey::from_bytes([1; 32]));
        let labelers = Labelers::new("did:web:a", k.clone(), "did:web:b", k).with_umbrae(id, ID);
        assert_eq!(labelers.umbrae_id(id), None);
        let s = HoldSubject::parse("did:plc:authorzaaaaaaaaaaaaaaaaa").unwrap();
        assert!(
            holding::apply(&pool, &labelers, id, &s, "she-her", None, "operator")
                .await
                .is_err()
        );
        for table in ["label", "umbrae_record", "label_action"] {
            let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(n, 0, "{table}");
        }
        assert_eq!(
            umbrae_id_of(&mut conn, id).await.unwrap().as_deref(),
            Some(ID)
        );
        assert!(!contains_umbrae_uri(
            "at://did:plc:abc/space/tools.umbrae.space/x"
        ));
    }
}
