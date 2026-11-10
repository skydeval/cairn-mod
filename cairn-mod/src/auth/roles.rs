//! Team roles and capabilities.
//!
//! `admin ⊃ moderator ⊃ triage`, as in Ozone. A caller's role is its row in
//! `member` (a `disabled` row is no role). Non-members may call only
//! `com.atproto.moderation.createReport` and the inbox methods
//! ([`NON_MEMBER_METHODS`]). A role failure answers `401
//! AuthenticationRequired` and writes no rows.
//!
//! **Feed generators.** A takedown or reverseTakedown of an
//! `app.bsky.feed.generator` record needs admin, and so does a label event
//! that creates or negates a `!`-prefixed system value on one. The test is
//! on the record's collection, so a `collection/rkey` record path matches
//! (Ozone's `includes('/app.bsky.feed.generator/')` never does). `!takedown`
//! and `!suspend` are refused in every label event later, as `400
//! UseTakedownEvent`; the role check runs first, so this gate leaves
//! them to that check and a moderator's label event naming them is not
//! refused here.

use crate::error::XrpcError;
use crate::model::subject::Subject;

/// The feed-generator collection.
pub const FEED_GENERATOR: &str = "app.bsky.feed.generator";

/// The methods a caller who is not a member may call: `createReport`
/// and every inbox method.
pub const NON_MEMBER_METHODS: [&str; 12] = [
    "com.atproto.moderation.createReport",
    "tools.ozone.inbox.listActionedSubjects",
    "tools.ozone.inbox.getActionedSubject",
    "tools.ozone.inbox.getUnreadCount",
    "tools.ozone.inbox.listNotifications",
    "tools.ozone.inbox.updateSeen",
    "tools.ozone.inbox.getNotificationPreferences",
    "tools.ozone.inbox.putNotificationPreferences",
    "tools.ozone.inbox.getAccountStatus",
    "tools.ozone.inbox.listReports",
    "tools.ozone.inbox.getReport",
    "tools.ozone.inbox.appealActionedSubject",
];

/// A team role, ordered from least to most capable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// Triage.
    Triage,
    /// Moderator.
    Moderator,
    /// Admin.
    Admin,
}

impl Role {
    /// The stored and CLI spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Triage => "triage",
            Self::Moderator => "moderator",
            Self::Admin => "admin",
        }
    }

    /// Parse the stored and CLI spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "triage" => Some(Self::Triage),
            "moderator" => Some(Self::Moderator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A row of capability table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    /// View queue, events, metadata and snapshots (gated fields redacted).
    View,
    /// Acknowledge, escalate, comment, tag, resolve appeal.
    Triage,
    /// Label, takedown, reverse, mute, unmute.
    Enforce,
    /// Resolve a re-index note.
    ResolveReindexNote,
    /// Takedown or reverse of a feed generator, or a `!` system label on one.
    FeedGeneratorEnforce,
    /// Reveal private content and list private posts and context.
    Reveal,
    /// Team management.
    TeamManagement,
    /// Link-safety writes: `addRule`, `updateRule`, `removeRule`,
    /// `syncSource` and the UI's add, edit, replace and remove (
    ///). Reads are [`Self::View`].
    SafelinkWrite,
    /// Live and historical stats, queue stats, reporter stats and the
    /// account timeline.
    ViewStats,
    /// Moderator-scoped stats.
    ModeratorStats,
    /// `refreshStats` and the UI's recompute form.
    RefreshStats,
}

impl Capability {
    /// The least role that has this capability.
    pub fn min_role(self) -> Role {
        match self {
            Self::View | Self::Triage | Self::Reveal | Self::ViewStats => Role::Triage,
            Self::Enforce | Self::ResolveReindexNote | Self::SafelinkWrite | Self::RefreshStats => {
                Role::Moderator
            }
            Self::FeedGeneratorEnforce | Self::TeamManagement | Self::ModeratorStats => Role::Admin,
        }
    }
}

/// Whether `role` (None = not a member) has `capability`; else the `401`.
///
/// # Errors
///
/// `401 AuthenticationRequired`.
pub fn require(role: Option<Role>, capability: Capability) -> Result<Role, XrpcError> {
    match role {
        Some(r) if r >= capability.min_role() => Ok(r),
        _ => Err(XrpcError::authentication_required()),
    }
}

/// Whether a caller who is not a member may call `nsid`.
pub fn non_member_may_call(nsid: &str) -> bool {
    NON_MEMBER_METHODS.contains(&nsid)
}

/// Whether `subject` is an `app.bsky.feed.generator` record.
pub fn is_feed_generator(subject: &Subject) -> bool {
    subject
        .record_path()
        .is_some_and(|r| r.collection() == FEED_GENERATOR)
}

/// Whether a stored record path (`collection/rkey`, `''` for an account)
/// is a feed generator.
pub fn is_feed_generator_path(record_path: &str) -> bool {
    record_path
        .split_once('/')
        .is_some_and(|(collection, rkey)| collection == FEED_GENERATOR && !rkey.is_empty())
}

/// The role check for a takedown or reverseTakedown of `subject`.
///
/// # Errors
///
/// `401 AuthenticationRequired`.
pub fn authorize_takedown(role: Option<Role>, subject: &Subject) -> Result<Role, XrpcError> {
    let r = require(role, Capability::Enforce)?;
    if is_feed_generator(subject) {
        require(Some(r), Capability::FeedGeneratorEnforce)
    } else {
        Ok(r)
    }
}

/// The role check for a label event on `subject` that creates `create` and
/// negates `negate`.
///
/// # Errors
///
/// `401 AuthenticationRequired`.
pub fn authorize_label_event<'a>(
    role: Option<Role>,
    subject: &Subject,
    create: impl IntoIterator<Item = &'a str>,
    negate: impl IntoIterator<Item = &'a str>,
) -> Result<Role, XrpcError> {
    let r = require(role, Capability::Enforce)?;
    let system_value = create
        .into_iter()
        .chain(negate)
        .any(|v| v.starts_with('!') && v != "!takedown" && v != "!suspend");
    if system_value && is_feed_generator(subject) {
        require(Some(r), Capability::FeedGeneratorEnforce)
    } else {
        Ok(r)
    }
}

/// The caller's role: its `member` row, unless disabled.
///
/// # Errors
///
/// The query failed.
pub async fn lookup(pool: &sqlx::PgPool, did: &str) -> Result<Option<Role>, sqlx::Error> {
    let row: Option<(String, bool)> =
        sqlx::query_as("SELECT role, disabled FROM member WHERE did = $1")
            .bind(did)
            .fetch_optional(pool)
            .await?;
    Ok(row.and_then(|(role, disabled)| (!disabled).then(|| Role::parse(&role)).flatten()))
}

/// Admit a verified caller to method `nsid`: its role when it is a member;
/// `None` for a non-member calling one of [`NON_MEMBER_METHODS`]; else the
/// `401`.
///
/// # Errors
///
/// `401 AuthenticationRequired` for a non-member on any other method;
/// `500` when the lookup fails.
pub async fn admit(pool: &sqlx::PgPool, iss: &str, nsid: &str) -> Result<Option<Role>, XrpcError> {
    match lookup(pool, iss).await {
        Ok(Some(role)) => Ok(Some(role)),
        Ok(None) if non_member_may_call(nsid) => Ok(None),
        Ok(None) => Err(XrpcError::authentication_required()),
        Err(e) => Err(crate::error::Error::from(e).to_xrpc()),
    }
}

/// Add `did` as a member with `role`, or change an existing member's role
/// and re-enable it. Times
/// come from the database clock.
///
/// # Errors
///
/// The statement failed.
pub async fn add_member(pool: &sqlx::PgPool, did: &str, role: Role) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO member (did, role, disabled, last_updated_by, created_at, updated_at)
         VALUES ($1, $2, false, 'operator', clock_timestamp(), clock_timestamp())
         ON CONFLICT (did) DO UPDATE
           SET role = EXCLUDED.role, disabled = false,
               last_updated_by = 'operator', updated_at = clock_timestamp()",
    )
    .bind(did)
    .bind(role.as_str())
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post() -> Subject {
        Subject::record("at://did:plc:a/app.bsky.feed.post/1").unwrap()
    }

    fn feedgen() -> Subject {
        Subject::record("at://did:plc:a/app.bsky.feed.generator/hot").unwrap()
    }

    fn status(r: Result<Role, XrpcError>) -> u16 {
        r.map_or_else(|e| e.status().as_u16(), |_| 200)
    }

    #[test]
    fn the_ladder_matches_the_capability_table() {
        use Capability::*;
        let table = [
            (View, [200, 200, 200]),
            (Triage, [200, 200, 200]),
            (Reveal, [200, 200, 200]),
            (Enforce, [401, 200, 200]),
            (ResolveReindexNote, [401, 200, 200]),
            (SafelinkWrite, [401, 200, 200]),
            (ViewStats, [200, 200, 200]),
            (RefreshStats, [401, 200, 200]),
            (FeedGeneratorEnforce, [401, 401, 200]),
            (TeamManagement, [401, 401, 200]),
            (ModeratorStats, [401, 401, 200]),
        ];
        for (cap, want) in table {
            let got =
                [Role::Triage, Role::Moderator, Role::Admin].map(|r| status(require(Some(r), cap)));
            assert_eq!(got, want, "{cap:?}");
            assert_eq!(status(require(None, cap)), 401, "{cap:?} non-member");
        }
        let e = require(None, View).unwrap_err();
        assert_eq!(e.body().error, "AuthenticationRequired");
    }

    #[test]
    fn non_members_may_report_and_read_their_inbox_only() {
        for m in NON_MEMBER_METHODS {
            assert!(non_member_may_call(m), "{m}");
        }
        for m in [
            "tools.ozone.moderation.emitEvent",
            "tools.ozone.moderation.queryStatuses",
            "tools.ozone.moderation.getSubjects",
            "tools.ozone.inbox.unknownMethod",
            "com.atproto.moderation.createReportX",
        ] {
            assert!(!non_member_may_call(m), "{m}");
        }
    }

    #[test]
    fn feed_generator_takedowns_need_admin() {
        assert_eq!(
            status(authorize_takedown(Some(Role::Moderator), &post())),
            200
        );
        assert_eq!(
            status(authorize_takedown(Some(Role::Moderator), &feedgen())),
            401
        );
        assert_eq!(
            status(authorize_takedown(Some(Role::Admin), &feedgen())),
            200
        );
        assert_eq!(status(authorize_takedown(Some(Role::Triage), &post())), 401);
        let account = Subject::account("did:plc:a").unwrap();
        assert_eq!(
            status(authorize_takedown(Some(Role::Moderator), &account)),
            200
        );
    }

    #[test]
    fn the_gate_matches_a_collection_rkey_path() {
        // Ozone's test, `recordPath.includes('/app.bsky.feed.generator/')`,
        // never matches this stored form; cairn's does.
        let path = feedgen().status_path();
        assert_eq!(path, "app.bsky.feed.generator/hot");
        assert!(!path.contains("/app.bsky.feed.generator/"));
        assert!(is_feed_generator_path(&path));
        assert!(!is_feed_generator_path("app.bsky.feed.post/hot"));
        assert!(!is_feed_generator_path("app.bsky.feed.generator/"));
        assert!(!is_feed_generator_path(""));
        assert!(!is_feed_generator_path("app.bsky.feed.generatorx/hot"));
    }

    #[test]
    fn system_labels_on_feed_generators_need_admin() {
        let m = Some(Role::Moderator);
        assert_eq!(
            status(authorize_label_event(m, &feedgen(), ["spam"], [])),
            200
        );
        assert_eq!(
            status(authorize_label_event(m, &feedgen(), ["!hide"], [])),
            401
        );
        assert_eq!(
            status(authorize_label_event(m, &feedgen(), [], ["!hide"])),
            401
        );
        assert_eq!(
            status(authorize_label_event(
                Some(Role::Admin),
                &feedgen(),
                ["!hide"],
                []
            )),
            200
        );
        assert_eq!(
            status(authorize_label_event(m, &post(), ["!hide"], [])),
            200
        );
        // Role first: triage is refused whatever the value.
        assert_eq!(
            status(authorize_label_event(
                Some(Role::Triage),
                &post(),
                ["!takedown"],
                []
            )),
            401
        );
        // !takedown / !suspend are left to the later UseTakedownEvent check.
        assert_eq!(
            status(authorize_label_event(m, &post(), ["!takedown"], [])),
            200
        );
        assert_eq!(
            status(authorize_label_event(m, &feedgen(), ["!suspend"], [])),
            200
        );
    }

    #[sqlx::test]
    async fn member_lookup_and_add(pool: sqlx::PgPool) {
        assert_eq!(lookup(&pool, "did:plc:m").await.unwrap(), None);
        add_member(&pool, "did:plc:m", Role::Triage).await.unwrap();
        assert_eq!(
            lookup(&pool, "did:plc:m").await.unwrap(),
            Some(Role::Triage)
        );
        add_member(&pool, "did:plc:m", Role::Admin).await.unwrap();
        assert_eq!(lookup(&pool, "did:plc:m").await.unwrap(), Some(Role::Admin));
        sqlx::query("UPDATE member SET disabled = true WHERE did = 'did:plc:m'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(lookup(&pool, "did:plc:m").await.unwrap(), None, "disabled");
        add_member(&pool, "did:plc:m", Role::Moderator)
            .await
            .unwrap();
        assert_eq!(
            lookup(&pool, "did:plc:m").await.unwrap(),
            Some(Role::Moderator),
            "add re-enables"
        );
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM member")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 1);
    }

    #[sqlx::test]
    async fn admit_lets_non_members_report_only(pool: sqlx::PgPool) {
        add_member(&pool, "did:plc:mod", Role::Moderator)
            .await
            .unwrap();
        assert_eq!(
            admit(&pool, "did:plc:mod", "tools.ozone.moderation.emitEvent")
                .await
                .unwrap(),
            Some(Role::Moderator)
        );
        assert_eq!(
            admit(&pool, "did:plc:x", "com.atproto.moderation.createReport")
                .await
                .unwrap(),
            None
        );
        let e = admit(&pool, "did:plc:x", "tools.ozone.moderation.emitEvent")
            .await
            .unwrap_err();
        assert_eq!(e.status().as_u16(), 401);
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM member")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 1, "a refusal writes nothing");
    }
}
