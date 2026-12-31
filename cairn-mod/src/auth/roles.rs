//! Team roles and permissions.
//!
//! **Roles are rows**: instance-wide, each with a rank (0 is
//! the highest), a set of [`Permission`]s from the fixed list and
//! an Ozone token. A member holds at most one role per labeler and at most
//! one instance role. Their **effective permissions on labeler L**
//! ([`Grants`]) are the union of the instance role's permissions and the
//! labeler-scope permissions of their role on L, counted only while L's
//! `disabled` flag (`member_role.disabled`) is unset and `member.disabled`
//! is false. A caller without an effective assignment on the labeler is not
//! a member there. Non-members may call only
//! `com.atproto.moderation.createReport` and the inbox methods
//! ([`NON_MEMBER_METHODS`]). A permission failure answers `401
//! AuthenticationRequired`, naming the missing permission for a member
//! ([`not_held`]), and writes no rows.
//!
//! **Every gate is one permission at its call site**, never a role name
//! ([`CALL_SITES`]). Each built-in role holds every permission split from a
//! check its role passed before roles became rows, so nothing changes for
//! existing members (tested against the database's built-in rows). [`Role`]
//! is the built-in roles below `owner` (the three original roles and the
//! verifier), and also the Ozone token tiers: the one place a token
//! decides anything is the stored-token checks (`managerRole`,
//! protected tags), where the caller's tier is [`Grants::token`], and who
//! may hand a token out ([`Role::covers`]).
//!
//! **No reveal permission in cairn**: reveal, the
//! kryphocron-post listing and context reads are open to every member of the
//! moderation team; `cases.view` is in every role. `horizon.reveal`
//! governs Reveal in the client only; nothing in cairn's own screens
//! checks it. `horizon.umbrae_posts` is the same for reading Umbrae
//! posts in the client: held by every built-in role but `verifier`.
//!
//! **Feed generators.** A takedown or reverseTakedown of an
//! `app.bsky.feed.generator` record needs `takedowns.feedgen` as well as
//! `takedowns`, and a label event that creates or negates a `!`-prefixed
//! system value on one needs it as well as `labels.system`. The test is on
//! the record's collection, so a `collection/rkey` record path matches
//! (Ozone's `includes('/app.bsky.feed.generator/')` never does). `!takedown`
//! and `!suspend` are refused in every label event later, as `400
//! UseTakedownEvent`; the permission check runs first, so this gate
//! leaves them to that check.

#![deny(clippy::wildcard_enum_match_arm)]

use sqlx::PgConnection;

use crate::error::XrpcError;
use crate::model::labeler::umbrae_gate;
use crate::model::subject::Subject;

/// The feed-generator collection.
pub const FEED_GENERATOR: &str = "app.bsky.feed.generator";

/// The primary labeler's id, the labeler a surface acts on unless it is
/// per-origin.
pub const PRIMARY: i64 = 1;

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

/// The built-in roles below `owner`, and the Ozone token tiers. The derived
/// order (`roleVerifier` < `roleTriage` < `roleModerator` < `roleAdmin`)
/// only picks which token is shown for a member who holds several; what a
/// token may grant is [`Role::covers`], since Ozone's verifier sits outside
/// the admin, moderator, triage chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// Verifier (`roleVerifier`): verification only.
    Verifier,
    /// Triage (`roleTriage`).
    Triage,
    /// Moderator (`roleModerator`).
    Moderator,
    /// Admin (`roleAdmin`).
    Admin,
}

/// `tools.ozone.team.defs#roleAdmin`.
pub const TOKEN_ADMIN: &str = "tools.ozone.team.defs#roleAdmin";
/// `tools.ozone.team.defs#roleModerator`.
pub const TOKEN_MODERATOR: &str = "tools.ozone.team.defs#roleModerator";
/// `tools.ozone.team.defs#roleTriage`.
pub const TOKEN_TRIAGE: &str = "tools.ozone.team.defs#roleTriage";
/// `tools.ozone.team.defs#roleVerifier`.
pub const TOKEN_VERIFIER: &str = "tools.ozone.team.defs#roleVerifier";

impl Role {
    /// Every token, from the strongest; the role editor's token options.
    pub const ALL: [Self; 4] = [Self::Admin, Self::Moderator, Self::Triage, Self::Verifier];

    /// The stored and built-in spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verifier => "verifier",
            Self::Triage => "triage",
            Self::Moderator => "moderator",
            Self::Admin => "admin",
        }
    }

    /// Parse the stored and built-in spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "verifier" => Some(Self::Verifier),
            "triage" => Some(Self::Triage),
            "moderator" => Some(Self::Moderator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    /// The `tools.ozone.team.defs` token.
    pub fn token(self) -> &'static str {
        match self {
            Self::Admin => TOKEN_ADMIN,
            Self::Moderator => TOKEN_MODERATOR,
            Self::Triage => TOKEN_TRIAGE,
            Self::Verifier => TOKEN_VERIFIER,
        }
    }

    /// A `tools.ozone.team.defs` token as its tier.
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            TOKEN_ADMIN => Some(Self::Admin),
            TOKEN_MODERATOR => Some(Self::Moderator),
            TOKEN_TRIAGE => Some(Self::Triage),
            TOKEN_VERIFIER => Some(Self::Verifier),
            _ => None,
        }
    }

    /// Whether a holder of this token may hand out `t` (create a role
    /// carrying it, change a role's token to it, or assign a role carrying
    /// it): an admin covers every token, a moderator the moderator and
    /// triage tokens, triage only its own, and a verifier none, not even its
    /// own, so that only an admin hands the verifier token out, as in Ozone.
    pub fn covers(self, t: Self) -> bool {
        match self {
            Self::Admin => true,
            Self::Moderator => matches!(t, Self::Moderator | Self::Triage),
            Self::Triage => t == Self::Triage,
            Self::Verifier => false,
        }
    }

    /// The token `getConfig` serves as `viewer.role`: Ozone's three-way
    /// answer, admin and moderator as they are and every other token (the
    /// verifier's included) as triage.
    pub fn viewer_token(self) -> &'static str {
        match self {
            Self::Admin => TOKEN_ADMIN,
            Self::Moderator => TOKEN_MODERATOR,
            Self::Triage | Self::Verifier => TOKEN_TRIAGE,
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a permission is granted by the instance role only, or per
/// labeler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Instance-wide: from the instance role only.
    Instance,
    /// Per labeler.
    Labeler,
}

impl Scope {
    /// `instance` or `labeler`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Instance => "instance",
            Self::Labeler => "labeler",
        }
    }
}

macro_rules! permissions {
    ($($(#[$doc:meta])* $v:ident = $id:literal, $scope:ident, $desc:literal;)+) => {
        /// The fixed permission list (with two splits: `reports.admin` and
        /// `email.send`).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Permission {
            $($(#[$doc])* $v,)+
        }

        impl Permission {
            /// Every permission, in the list's order.
            pub const ALL: &'static [Permission] = &[$(Permission::$v,)+];

            /// The stored id (`cases.view`, …).
            pub fn id(self) -> &'static str {
                match self { $(Self::$v => $id,)+ }
            }

            /// Instance or labeler scope.
            pub fn scope(self) -> Scope {
                match self { $(Self::$v => Scope::$scope,)+ }
            }

            /// What it allows.
            pub fn description(self) -> &'static str {
                match self { $(Self::$v => $desc,)+ }
            }

            /// A stored id as a permission.
            pub fn parse(id: &str) -> Option<Self> {
                match id { $($id => Some(Self::$v),)+ _ => None }
            }
        }
    };
}

permissions! {
    /// Create, retire and un-retire labelers.
    InstanceLabelers = "instance.labelers", Instance,
        "create labelers (the wizard), retire and un-retire them";
    /// Create, rename, reorder, edit and delete roles.
    InstanceRoles = "instance.roles", Instance,
        "create, rename, reorder, edit and delete roles, and set the Ozone tokens' wire defaults";
    /// Add and disable roster members, assign instance roles.
    InstanceMembers = "instance.members", Instance,
        "add and disable roster members, assign instance roles";
    /// Read the configuration and labels-only audit.
    InstanceAudit = "instance.audit", Instance,
        "read the configuration and labels-only audit in the UI";
    /// Read the openings log.
    OpeningsView = "openings.view", Instance,
        "read the openings log: who on the team opened which kryphocron or Umbrae post";
    /// Edit, delete, clear and export the openings log.
    OpeningsManage = "openings.manage", Instance,
        "read, edit, delete, clear and export the openings log";
    /// The queue, events, subjects, snapshots and reports; always held.
    CasesView = "cases.view", Labeler,
        "the queue, events, subjects, snapshots (gated fields redacted), reports and the labeler's pages, read-only; always held";
    /// Acknowledge, escalate, comment, tag, resolve appeal.
    CasesTriage = "cases.triage", Labeler,
        "acknowledge, escalate, comment, tag, resolve appeal, priority scores, and the triage report actions";
    /// Queue, routing and assignment management.
    ReportsManage = "reports.manage", Labeler,
        "create, edit and delete report queues, route reports, and join or leave queues yourself";
    /// The reports admin-only gates.
    ReportsAdmin = "reports.admin", Labeler,
        "strict-access queues (see every one, set the flag, add their members) and queue membership and report claims for another member";
    /// Label events with configured values.
    LabelsApply = "labels.apply", Labeler,
        "label events with configured values";
    /// `!`-prefixed system values in label events.
    LabelsSystem = "labels.system", Labeler,
        "!-prefixed system values in label events (never !takedown or !suspend)";
    /// Takedown and reverseTakedown.
    Takedowns = "takedowns", Labeler,
        "takedown and reverseTakedown, with strikes, and a manual re-read of a record";
    /// Feed-generator takedowns and system labels, in addition.
    TakedownsFeedgen = "takedowns.feedgen", Labeler,
        "feed-generator takedowns and system labels, in addition to takedowns or labels.system";
    /// Mute and unmute subjects and reporters.
    Mutes = "mutes", Labeler,
        "mute and unmute subjects, and mute and unmute reporters";
    /// Resolve a re-index note.
    ReindexResolve = "reindex.resolve", Labeler,
        "resolve a re-index note";
    /// cairn's email composer and the templates.
    Email = "email", Labeler,
        "cairn's email composer and the communication templates";
    /// An email event through the Ozone API.
    EmailSend = "email.send", Labeler,
        "an email event (modEventEmail) through the Ozone API";
    /// Scheduled actions and batches.
    Scheduled = "scheduled", Labeler,
        "schedule and cancel scheduled actions";
    /// The settings admin tabs.
    Settings = "settings", Labeler,
        "the settings tabs: policies, protected tags, severity and priority levels";
    /// The "an admin passes" cases of the settings' data-driven checks.
    SettingsAdmin = "settings.admin", Labeler,
        "pass every protected-tag rule, and set report priorities";
    /// Sets.
    Sets = "sets", Labeler,
        "sets and their values";
    /// Link-rule writes.
    Safelink = "safelink", Labeler,
        "link-rule writes";
    /// Stats and the account timeline.
    Stats = "stats", Labeler,
        "stats and the account timeline";
    /// Moderator-scoped stats.
    StatsModerators = "stats.moderators", Labeler,
        "moderator-scoped stats";
    /// `refreshStats`.
    StatsRefresh = "stats.refresh", Labeler,
        "recompute stats (refreshStats)";
    /// Assign and remove labeler roles on this labeler.
    TeamAssign = "team.assign", Labeler,
        "assign and remove roles on this labeler, and set its disabled flags";
    /// Edit definitions and reasons.
    LabelerDefinitions = "labeler.definitions", Labeler,
        "edit definitions and reasons";
    /// Identity, twin, request settings and rules, key rotation.
    LabelerSetup = "labeler.setup", Labeler,
        "identity, kryphocron twin, request settings and rules, key rotation";
    /// Publish.
    LabelerPublish = "labeler.publish", Labeler,
        "publish the labeler's records";
    /// Reveal in the client. No call site in cairn's own screens: its
    /// holders are listed by `tools.cairn.team.getRevealHolders`.
    HorizonReveal = "horizon.reveal", Labeler,
        "use Reveal in {client}";
    /// Read Umbrae posts in the client. No call site in cairn's own
    /// screens.
    HorizonUmbraePosts = "horizon.umbrae_posts", Labeler,
        "read Umbrae posts in {client}";
    /// Grant and revoke verifications through the instance's verifier.
    VerificationManage = "verification.manage", Labeler,
        "grant and revoke verifications through the instance's verifier, acting on this labeler";
    /// Read the personal data stored beside events.
    PrivacyView = "privacy.view", Labeler,
        "read age-assurance IPs and user agents and email bodies on this labeler's events";
    /// Divert a record's blobs.
    Divert = "divert", Labeler,
        "divert a record's blobs (modEventDivert); its follow-up takedown needs what a takedown needs";
    /// Override an account's age-assurance state.
    AgeAssuranceOverride = "age_assurance.override", Labeler,
        "override an account's age-assurance state (ageAssuranceOverrideEvent)";
    /// Purge an account's age-assurance details.
    AgeAssurancePurge = "age_assurance.purge", Labeler,
        "purge an account's age-assurance details (ageAssurancePurgeEvent)";
    /// Revoke an account's credentials at its PDS.
    CredentialsRevoke = "credentials.revoke", Labeler,
        "revoke an account's credentials at its PDS, as an event or through the proxied method";
    /// Read messages around a reported one.
    ChatContext = "chat.context", Labeler,
        "read the messages around a reported chat message (getMessageContext)";
    /// A push worker's methods.
    InboxPush = "inbox.push", Labeler,
        "collect inbox notifications to push: for a push worker's account";
}

impl Permission {
    const fn bit(self) -> u64 {
        1 << (self as u32)
    }
}

/// A set of permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Perms(u64);

impl Perms {
    /// No permission.
    pub const NONE: Self = Self(0);

    /// The set of `list`.
    pub const fn of(list: &[Permission]) -> Self {
        let mut bits = 0;
        let mut i = 0;
        while i < list.len() {
            bits |= list[i].bit();
            i += 1;
        }
        Self(bits)
    }

    /// Every permission.
    pub const fn all() -> Self {
        Self::of(Permission::ALL)
    }

    /// Whether `p` is in the set.
    pub fn has(self, p: Permission) -> bool {
        self.0 & p.bit() != 0
    }

    /// The union.
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The set without `other`'s permissions.
    #[must_use]
    pub fn minus(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Whether every permission of `self` is in `other`.
    pub fn within(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }

    /// The labeler-scope permissions of the set.
    #[must_use]
    pub fn labeler_scope(self) -> Self {
        Self(self.0 & !INSTANCE_SCOPE.0)
    }

    /// The permissions, in the list's order.
    pub fn iter(self) -> impl Iterator<Item = Permission> {
        Permission::ALL
            .iter()
            .copied()
            .filter(move |p| self.has(*p))
    }

    /// The stored ids, in the list's order.
    pub fn ids(self) -> Vec<&'static str> {
        self.iter().map(Permission::id).collect()
    }

    /// The set of stored ids; an id this binary does not know (a later
    /// version's) is left out.
    pub fn from_ids<'a>(ids: impl IntoIterator<Item = &'a str>) -> Self {
        Self(
            ids.into_iter()
                .filter_map(Permission::parse)
                .fold(0, |b, p| b | p.bit()),
        )
    }
}

/// The instance-scope permissions.
pub const INSTANCE_SCOPE: Perms = Perms::of(&[
    Permission::InstanceLabelers,
    Permission::InstanceRoles,
    Permission::InstanceMembers,
    Permission::InstanceAudit,
    Permission::OpeningsView,
    Permission::OpeningsManage,
]);

/// The built-in `owner`: every permission.
pub const OWNER_PERMS: Perms = Perms::all();

/// The built-in `admin`: everything but `instance.labelers` and
/// `instance.roles`, and `horizon.reveal`, `openings.view` and
/// `openings.manage`, which only `owner` holds by default. The openings log
/// covers the members holding `admin` too.
pub const ADMIN_PERMS: Perms = Perms::all().minus_const(Perms::of(&[
    Permission::InstanceLabelers,
    Permission::InstanceRoles,
    Permission::HorizonReveal,
    Permission::OpeningsView,
    Permission::OpeningsManage,
]));

/// The built-in `moderator`: every permission a moderator gate checks.
pub const MODERATOR_PERMS: Perms = Perms::of(&[
    Permission::CasesView,
    Permission::CasesTriage,
    Permission::ReportsManage,
    Permission::LabelsApply,
    Permission::LabelsSystem,
    Permission::Takedowns,
    Permission::Mutes,
    Permission::ReindexResolve,
    Permission::Email,
    Permission::EmailSend,
    Permission::Scheduled,
    Permission::Sets,
    Permission::Safelink,
    Permission::Stats,
    Permission::StatsRefresh,
    Permission::Divert,
    Permission::AgeAssuranceOverride,
    Permission::AgeAssurancePurge,
    Permission::ChatContext,
    Permission::PrivacyView,
    Permission::HorizonUmbraePosts,
    Permission::InboxPush,
]);

/// The built-in `triage`: every permission a triage gate checks.
pub const TRIAGE_PERMS: Perms = Perms::of(&[
    Permission::CasesView,
    Permission::CasesTriage,
    Permission::EmailSend,
    Permission::Stats,
    Permission::HorizonUmbraePosts,
]);

/// What the role editor ticks for a new role, besides `cases.view`.
pub const NEW_ROLE_PERMS: Perms = Perms::of(&[Permission::HorizonUmbraePosts]);

/// The built-in `verifier`: verification, and the read every role has.
pub const VERIFIER_PERMS: Perms =
    Perms::of(&[Permission::CasesView, Permission::VerificationManage]);

impl Perms {
    const fn minus_const(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// A built-in role's permissions.
pub const fn built_in_perms(role: Role) -> Perms {
    match role {
        Role::Admin => ADMIN_PERMS,
        Role::Moderator => MODERATOR_PERMS,
        Role::Triage => TRIAGE_PERMS,
        Role::Verifier => VERIFIER_PERMS,
    }
}

/// What a caller holds on one labeler: its effective permissions there
/// (instance-scope ones from the instance role only) and its Ozone token on
/// it, the stronger of its instance role's and its role on the labeler's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grants {
    /// The effective permissions.
    pub perms: Perms,
    /// The Ozone token tier: the caller's tier in the stored-token checks.
    pub token: Role,
}

impl Grants {
    /// Whether `p` is held.
    pub fn has(self, p: Permission) -> bool {
        self.perms.has(p)
    }

    /// The token tier's name (`admin`, `moderator`, `triage`), for logs and
    /// the UI's header.
    pub fn as_str(self) -> &'static str {
        self.token.as_str()
    }

    /// A built-in role held as an instance role (every permission it has).
    pub const fn built_in(role: Role) -> Self {
        Self {
            perms: built_in_perms(role),
            token: role,
        }
    }

    /// The built-in `owner` as an instance role.
    pub fn owner() -> Self {
        Self {
            perms: OWNER_PERMS,
            token: Role::Admin,
        }
    }
}

impl From<Role> for Grants {
    fn from(role: Role) -> Self {
        Self::built_in(role)
    }
}

/// The `401` for a member who lacks `p` on the labeler.
pub fn not_held(p: Permission) -> XrpcError {
    XrpcError::authentication_required_msg(format!(
        "your cairn role on this labeler does not include `{}`",
        p.id()
    ))
}

/// Whether `grants` (None = not a member) holds `p`; else the `401`.
///
/// # Errors
///
/// `401 AuthenticationRequired`.
pub fn require(grants: Option<Grants>, p: Permission) -> Result<Grants, XrpcError> {
    match grants {
        Some(g) if g.has(p) => Ok(g),
        Some(_) => Err(not_held(p)),
        None => Err(XrpcError::authentication_required()),
    }
}

/// Whether a caller who is not a member may call `nsid`.
pub fn non_member_may_call(nsid: &str) -> bool {
    NON_MEMBER_METHODS.contains(&nsid)
}

/// Whether `subject` is an `app.bsky.feed.generator` record.
pub fn is_feed_generator(subject: &Subject) -> bool {
    match subject.kind() {
        crate::model::subject::SubjectKind::Record(r) => r.collection() == FEED_GENERATOR,
        crate::model::subject::SubjectKind::Account
        | crate::model::subject::SubjectKind::Message { .. }
        | crate::model::subject::SubjectKind::Convo { .. }
        | crate::model::subject::SubjectKind::Umbrae(_) => false,
    }
}

/// Whether a stored record path (`collection/rkey`, `''` for an account)
/// is a feed generator.
pub fn is_feed_generator_path(record_path: &str) -> bool {
    record_path
        .split_once('/')
        .is_some_and(|(collection, rkey)| collection == FEED_GENERATOR && !rkey.is_empty())
}

/// The check for a takedown or reverseTakedown of `subject`: `takedowns`,
/// and `takedowns.feedgen` on a feed generator.
///
/// # Errors
///
/// `401 AuthenticationRequired`.
pub fn authorize_takedown(grants: Option<Grants>, subject: &Subject) -> Result<Grants, XrpcError> {
    let g = require(grants, Permission::Takedowns)?;
    if is_feed_generator(subject) {
        require(Some(g), Permission::TakedownsFeedgen)
    } else {
        Ok(g)
    }
}

/// The check for a divert of `subject`'s blobs: `divert`, and then exactly
/// what its follow-up takedown needs ([`authorize_takedown`]), so a divert
/// never reaches a takedown its caller could not make.
///
/// # Errors
///
/// `401 AuthenticationRequired`.
pub fn authorize_divert(grants: Option<Grants>, subject: &Subject) -> Result<Grants, XrpcError> {
    let g = require(grants, Permission::Divert)?;
    authorize_takedown(Some(g), subject)
}

/// The most messages `getMessageContext` serves on each side of a reported
/// message.
pub const MESSAGE_CONTEXT_MAX: u32 = 5;

/// `getMessageContext`'s window on each side for a caller with `grants`
/// who asked for `requested`: capped at [`MESSAGE_CONTEXT_MAX`] with
/// `chat.context`, else 0 (the reported message alone).
pub fn message_context_window(grants: Grants, requested: u32) -> u32 {
    if grants.has(Permission::ChatContext) {
        requested.min(MESSAGE_CONTEXT_MAX)
    } else {
        0
    }
}

/// The check for a label event on `subject` that creates `create` and
/// negates `negate`: `labels.apply`; `labels.system` for a `!` value
/// (not `!takedown` / `!suspend`); and `takedowns.feedgen` for one on a feed
/// generator.
///
/// # Errors
///
/// `401 AuthenticationRequired`.
pub fn authorize_label_event<'a>(
    grants: Option<Grants>,
    subject: &Subject,
    create: impl IntoIterator<Item = &'a str>,
    negate: impl IntoIterator<Item = &'a str>,
) -> Result<Grants, XrpcError> {
    let g = require(grants, Permission::LabelsApply)?;
    let system_value = create
        .into_iter()
        .chain(negate)
        .any(|v| v.starts_with('!') && v != "!takedown" && v != "!suspend");
    if !system_value {
        return Ok(g);
    }
    require(Some(g), Permission::LabelsSystem)?;
    if is_feed_generator(subject) {
        require(Some(g), Permission::TakedownsFeedgen)
    } else {
        Ok(g)
    }
}

/// Which built-in roles pass a call site: the gate matrix's columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passes {
    /// A gate from before roles became rows: the least of the three
    /// original roles that passed it, and every stronger one. The built-in
    /// `verifier` passes it only when it checks `cases.view` (the verifier
    /// reaches verification and the reads only, a declared narrowing of
    /// Ozone, whose verifier passes its moderator gate).
    AtLeast(Role),
    /// A gate of a permission added with the verifier role: exactly the
    /// built-ins listed (the owner always).
    Held(&'static [Role]),
}

impl Passes {
    /// Whether the built-in `r` passes a site of this kind that checks `p`.
    pub fn built_in(self, r: Role, p: Permission) -> bool {
        match self {
            Self::AtLeast(_) if r == Role::Verifier => p == Permission::CasesView,
            Self::AtLeast(least) => r >= least,
            Self::Held(list) => list.contains(&r),
        }
    }
}

/// One permission check of the code, with the built-in roles that pass it.
/// The token-tier checks are [`TOKEN_CHECKS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallSite {
    /// Where it is.
    pub site: &'static str,
    /// The built-ins that pass it.
    pub passes: Passes,
    /// The permission it checks now.
    pub permission: Permission,
}

const fn site(site: &'static str, before: Role, permission: Permission) -> CallSite {
    CallSite {
        site,
        passes: Passes::AtLeast(before),
        permission,
    }
}

const fn held(site: &'static str, holders: &'static [Role], permission: Permission) -> CallSite {
    CallSite {
        site,
        passes: Passes::Held(holders),
        permission,
    }
}

/// Every permission check of the XRPC and UI surfaces: the gate matrix.
/// Each built-in role passes a site exactly when its column says so, the
/// three original roles as they did before roles became rows
/// (`the_built_in_roles_reproduce_every_call_site`).
pub const CALL_SITES: &[CallSite] = {
    use Permission as P;
    use Role::{Admin as A, Moderator as M, Triage as T, Verifier as V};
    &[
        // Verification: the origin's labeler on the wire, the switcher's in
        // the UI.
        held(
            "xrpc/verification.rs grantVerifications, revokeVerifications",
            &[A, V],
            P::VerificationManage,
        ),
        site("xrpc/verification.rs listVerifications", T, P::CasesView),
        held(
            "ui/verification.rs Grant, Bulk grant and Revoke (the Verifications screen and the subject's Verification card)",
            &[A, V],
            P::VerificationManage,
        ),
        held(
            "ui/verification.rs Configure → Verification (read-only, verification.manage on any labeler)",
            &[A, V],
            P::VerificationManage,
        ),
        site(
            "ui/verification.rs the trust note (labeler.setup on the primary)",
            A,
            P::LabelerSetup,
        ),
        site(
            "ui/verifier.rs the verifier's setup, removal, sign-in and sign-out (labeler.setup on the primary)",
            A,
            P::LabelerSetup,
        ),
        // xrpc
        site(
            "xrpc/emit_event.rs authorize (emitEvent, and emitEvents for each subject): takedown, reverseTakedown",
            M,
            P::Takedowns,
        ),
        site(
            "xrpc/emit_event.rs authorize: feed-generator takedown",
            A,
            P::TakedownsFeedgen,
        ),
        site(
            "xrpc/emit_event.rs authorize: label (emitEvents: the whole request)",
            M,
            P::LabelsApply,
        ),
        site(
            "xrpc/emit_event.rs authorize: label with a ! system value",
            M,
            P::LabelsSystem,
        ),
        site(
            "xrpc/emit_event.rs authorize: ! system label on a feed generator",
            A,
            P::TakedownsFeedgen,
        ),
        site("xrpc/emit_event.rs authorize: mute, unmute", M, P::Mutes),
        site(
            "xrpc/emit_event.rs authorize: muteReporter, unmuteReporter",
            M,
            P::Mutes,
        ),
        site(
            "xrpc/emit_event.rs authorize: priorityScore",
            T,
            P::CasesTriage,
        ),
        site("xrpc/emit_event.rs authorize: email", T, P::EmailSend),
        site(
            "xrpc/report createActivity, closeReports, closeReport, assignModerator, unassignModerator, reassignQueue",
            T,
            P::CasesTriage,
        ),
        site(
            "ui/report.rs claim, unclaim, view (the viewer's claim), activity, reassign; ui/report_actions.rs No-action",
            T,
            P::CasesTriage,
        ),
        site(
            "xrpc/emit_event.rs authorize: report, acknowledge, escalate, comment, tag, resolveAppeal, scheduleTakedown, cancelScheduledTakedown",
            T,
            P::CasesTriage,
        ),
        // The divert, age-assurance and credential-revocation types.
        held(
            "xrpc/emit_event.rs authorize: modEventDivert (then authorize_takedown)",
            &[A, M],
            P::Divert,
        ),
        held(
            "xrpc/emit_event.rs authorize: ageAssuranceOverrideEvent",
            &[A, M],
            P::AgeAssuranceOverride,
        ),
        held(
            "xrpc/emit_event.rs authorize: ageAssurancePurgeEvent",
            &[A, M],
            P::AgeAssurancePurge,
        ),
        held(
            "xrpc/emit_event.rs authorize: revokeAccountCredentialsEvent",
            &[A],
            P::CredentialsRevoke,
        ),
        held(
            "xrpc/pds_proxy.rs com.atproto.temp.revokeAccountCredentials (proxied, no event)",
            &[A],
            P::CredentialsRevoke,
        ),
        held(
            "ui/registry.rs Revoke credentials (the account's danger section)",
            &[A],
            P::CredentialsRevoke,
        ),
        site("xrpc/pds_proxy.rs getAccountPreferences", M, P::Takedowns),
        held(
            "xrpc/pds_proxy.rs hosting.getAccountHistory, signature.findCorrelation, findRelatedAccounts, searchAccounts, admin.searchAccounts",
            &[A, M],
            P::PrivacyView,
        ),
        site("xrpc/team.rs deleteMember", A, P::TeamAssign),
        site(
            "xrpc/report/moderator_activity.rs queryModeratorActivity",
            A,
            P::StatsModerators,
        ),
        site(
            "xrpc/emit_event.rs authorize: ageAssuranceEvent, accountEvent, identityEvent, recordEvent",
            T,
            P::CasesTriage,
        ),
        site("xrpc/get_subjects.rs getSubjects", T, P::CasesView),
        site(
            "xrpc/appview_reads.rs getPostVersions, getAtmosphereRecordView",
            T,
            P::CasesView,
        ),
        site(
            "xrpc/chat.rs getMessageContext, getConvo, getConvos, getConvoMembers, getActorMetadata",
            T,
            P::CasesView,
        ),
        site(
            "xrpc/moderation.rs reads (queryStatuses, queryEvents, getEvent, getRecord(s), getRepo(s), searchRepos)",
            T,
            P::CasesView,
        ),
        // `privacy.view` (auth/privacy.rs): the fields left out without it.
        held(
            "xrpc/moderation.rs queryEvents, getEvent, and emit_event.rs's answer: an email's content, an ageAssuranceEvent's IPs and user agents",
            &[A, M],
            P::PrivacyView,
        ),
        held(
            "xrpc/report/views.rs getReport, reassignQueue: the same fields in actions",
            &[A, M],
            P::PrivacyView,
        ),
        held(
            "xrpc/scheduled.rs listScheduledActions: eventData.emailContent",
            &[A, M],
            P::PrivacyView,
        ),
        held(
            "auth/roles.rs message_context_window: getMessageContext's window above 0",
            &[A, M],
            P::ChatContext,
        ),
        held(
            "ui/chat.rs Load context: the window above 0 (message_context_window)",
            &[A, M],
            P::ChatContext,
        ),
        site("xrpc/server.rs getConfig", T, P::CasesView),
        site(
            "xrpc/setting.rs listOptions, upsertOption, removeOptions (then the token checks)",
            T,
            P::CasesView,
        ),
        site("xrpc/set.rs every set method", M, P::Sets),
        site("xrpc/scheduled.rs scheduleAction", M, P::Scheduled),
        site("xrpc/scheduled.rs listScheduledActions", T, P::CasesView),
        site("xrpc/scheduled.rs cancelScheduledActions", M, P::Scheduled),
        site(
            "xrpc/communication.rs templates (communication/templates.rs require_email)",
            M,
            P::Email,
        ),
        site(
            "xrpc/team.rs listMembers, listOnlineMembers",
            T,
            P::CasesView,
        ),
        site(
            "xrpc/team.rs addMember, updateMember (then the hierarchy, model/team.rs)",
            A,
            P::TeamAssign,
        ),
        site(
            "xrpc/report/reads.rs queryReports, getReport, activities",
            T,
            P::CasesView,
        ),
        site(
            "xrpc/report/queues.rs createQueue, updateQueue",
            M,
            P::ReportsManage,
        ),
        site(
            "xrpc/report/queues.rs createQueue / updateQueue with strictAccess",
            A,
            P::ReportsAdmin,
        ),
        site(
            "xrpc/report/moves.rs deleteQueue, routeReports",
            M,
            P::ReportsManage,
        ),
        site(
            "model/queues.rs QueueAccess: every strict-access queue",
            A,
            P::ReportsAdmin,
        ),
        site(
            "xrpc/report/membership.rs addMember, removeMember (queue)",
            M,
            P::ReportsManage,
        ),
        site(
            "xrpc/report/membership.rs another DID, or a strict-access queue",
            A,
            P::ReportsAdmin,
        ),
        site(
            "xrpc/report/claims.rs assignModerator for another DID",
            A,
            P::ReportsAdmin,
        ),
        site(
            "xrpc/report/stats.rs live and historical stats, getStatGroupDetails",
            T,
            P::Stats,
        ),
        site("xrpc/report/stats.rs moderatorDid", A, P::StatsModerators),
        site("xrpc/report/stats.rs refreshStats", M, P::StatsRefresh),
        site(
            "model/safelink/read.rs queryRules, queryEvents, queryLog",
            T,
            P::CasesView,
        ),
        site(
            "model/safelink/write.rs addRule, updateRule, removeRule; sync.rs syncSource",
            M,
            P::Safelink,
        ),
        site(
            "model/settings.rs report priorities (priority_gate)",
            A,
            P::SettingsAdmin,
        ),
        site(
            "model/protected_tags.rs an admin passes every rule",
            A,
            P::SettingsAdmin,
        ),
        site(
            "xrpc/direct_moderation.rs emitDirectEvent: a flag",
            T,
            P::CasesTriage,
        ),
        site(
            "xrpc/direct_moderation.rs emitDirectEvent: a labels-only labeler's label",
            M,
            P::LabelsApply,
        ),
        site(
            "xrpc/direct_moderation.rs getDirectLabeler: audience members",
            A,
            P::LabelerSetup,
        ),
        // ui
        site("ui/actions.rs label panel", M, P::LabelsApply),
        site("ui/actions.rs mute and mute-reporter panels", M, P::Mutes),
        site(
            "ui/actions.rs takedown panel (authorize_takedown)",
            M,
            P::Takedowns,
        ),
        site("ui/actions.rs manual re-read", M, P::Takedowns),
        site(
            "ui/outbox.rs CDN Retry, ui/status.rs failed CDN banner (the row's labeler)",
            M,
            P::Takedowns,
        ),
        site(
            "ui/configure.rs Integrations (labeler.setup on the primary)",
            A,
            P::LabelerSetup,
        ),
        site(
            "ui/actions.rs, ui/outbox.rs resolve a re-index note",
            M,
            P::ReindexResolve,
        ),
        site("ui/analytics.rs moderator stats", A, P::StatsModerators),
        site("ui/analytics/history.rs history", A, P::StatsModerators),
        site("ui/analytics.rs refresh", M, P::StatsRefresh),
        site("ui/configure.rs sets tab", M, P::Sets),
        site(
            "ui/configure.rs policies, protected tags, severity and priority tabs (edit)",
            A,
            P::Settings,
        ),
        site(
            "ui/compose.rs, ui/automated.rs, ui/workspace.rs email composer",
            M,
            P::Email,
        ),
        site("ui/communication.rs templates", M, P::Email),
        site("ui/queues.rs edit queues, join", M, P::ReportsManage),
        site(
            "ui/queues.rs strict-access queues, the team list",
            A,
            P::ReportsAdmin,
        ),
        site("ui/report.rs claim for another member", A, P::ReportsAdmin),
        site("ui/safelink.rs link-rule edits", M, P::Safelink),
        site("ui/standing.rs mute reporter", M, P::Mutes),
        site("ui/scheduled.rs cancel", M, P::Scheduled),
        held(
            "ui/screens.rs email_line: email bodies on the Activity screen, the subject history and the Communication section",
            &[A, M],
            P::PrivacyView,
        ),
        held(
            "ui/scheduled.rs card: a scheduled takedown's email body",
            &[A, M],
            P::PrivacyView,
        ),
        site(
            "ui/workspace.rs takedown and scheduled takedown",
            M,
            P::Takedowns,
        ),
        site("ui/workspace.rs scheduled batch takedown", M, P::Scheduled),
        site("ui/strikes.rs follow-ups", M, P::Takedowns),
        site(
            "ui/screens.rs team role changes (then the hierarchy)",
            A,
            P::TeamAssign,
        ),
        // The openings log: the member's instance role, on any labeler.
        held(
            "ui/openings.rs the openings log (openings.manage reads it too); ui/who.rs its menu entry",
            &[],
            P::OpeningsView,
        ),
        held(
            "ui/openings.rs edit, delete, clear and export",
            &[],
            P::OpeningsManage,
        ),
        held(
            "xrpc/inbox/push.rs claimPushNotifications, ackPushNotifications, getPushPreference",
            &[A, M],
            P::InboxPush,
        ),
        site("every ui page (signed_in)", T, P::CasesView),
    ]
};

/// The stored-token checks: the caller's tier is [`Grants::token`], and "an admin passes"
/// is `settings.admin`.
pub const TOKEN_CHECKS: &[&str] = &[
    "model/settings.rs manageable_roles: a setting's managerRole (upsertOption, removeOptions)",
    "model/protected_tags.rs assert_tag_auth, assert_protected_action: a protected tag's roles",
];

fn grants_of(
    instance: Option<(Vec<String>, String)>,
    labeler: Option<(Vec<String>, String)>,
) -> Option<Grants> {
    let mut out: Option<Grants> = None;
    let mut add = |perms: Perms, token: &str| {
        let token = Role::from_token(token).unwrap_or(Role::Triage);
        let g = out.get_or_insert(Grants {
            perms: Perms::NONE,
            token,
        });
        g.perms = g.perms.union(perms);
        g.token = g.token.max(token);
    };
    if let Some((p, t)) = &instance {
        add(Perms::from_ids(p.iter().map(String::as_str)), t);
    }
    if let Some((p, t)) = &labeler {
        add(
            Perms::from_ids(p.iter().map(String::as_str)).labeler_scope(),
            t,
        );
    }
    out.map(|mut g| {
        // `cases.view` is in every role.
        g.perms = g.perms.union(Perms::of(&[Permission::CasesView]));
        g
    })
}

type GrantsRow = (
    Option<Vec<String>>,
    Option<String>,
    Option<Vec<String>>,
    Option<String>,
);

/// `did`'s effective grants on labeler `labeler_id`: `None` without
/// an effective assignment there, and on a disabled (retired) or deleted
/// labeler, which nobody acts as. An Umbrae twin's team is its parent's: a
/// role on the parent is a role on its twin.
///
/// # Errors
///
/// The query failed.
pub async fn grants_on(
    conn: &mut PgConnection,
    did: &str,
    labeler_id: i64,
) -> Result<Option<Grants>, sqlx::Error> {
    let row: Option<GrantsRow> = sqlx::query_as(&format!(
        "SELECT ir.permissions, ir.ozone_token, lr.permissions, lr.ozone_token
         FROM member m
         LEFT JOIN role ir ON ir.id = m.instance_role_id
         LEFT JOIN member_role mr ON mr.member_did = m.did
              AND mr.labeler_id = coalesce(
                  (SELECT t.umbrae_twin_of FROM labeler t WHERE t.id = $2), $2)
         LEFT JOIN role lr ON lr.id = mr.role_id
         WHERE m.did = $1 AND NOT m.disabled AND NOT coalesce(mr.disabled, false)
           AND NOT EXISTS (SELECT 1 FROM labeler l
                           WHERE l.id = $2
                             AND (l.state IN ('retired', 'deleted') OR {}))",
        umbrae_gate::unloadable_sql("l")
    ))
    .bind(did)
    .bind(labeler_id)
    .fetch_optional(conn)
    .await?;
    Ok(row.and_then(|(ip, it, lp, lt)| grants_of(ip.zip(it), lp.zip(lt))))
}

/// `did`'s instance grants: its instance role's permissions, while
/// it can sign in; `None` otherwise.
///
/// # Errors
///
/// The query failed.
pub async fn instance_grants(
    conn: &mut PgConnection,
    did: &str,
) -> Result<Option<Grants>, sqlx::Error> {
    let row: Option<(Vec<String>, String)> = sqlx::query_as(
        "SELECT r.permissions, r.ozone_token FROM member m JOIN role r ON r.id = m.instance_role_id
         WHERE m.did = $1 AND EXISTS (SELECT 1 FROM member_effective e WHERE e.did = m.did)",
    )
    .bind(did)
    .fetch_optional(conn)
    .await?;
    Ok(grants_of(row, None))
}

/// Whether `did` may sign in: an effective assignment on at least one
/// labeler.
///
/// # Errors
///
/// The query failed.
pub async fn can_sign_in(pool: &sqlx::PgPool, did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM member_effective e JOIN labeler l ON l.id = e.labeler_id
                        WHERE e.did = $1 AND NOT ({}))",
        umbrae_gate::unloadable_sql("l")
    ))
    .bind(did)
    .fetch_one(pool)
    .await
}

/// Whether `did` is a member on the PDS-proxied role API
/// (`tools.cairn.team.*` on `/xrpc/`): an instance role while enabled, or
/// an effective assignment on a labeler with a public identity. A member
/// whose only roles are on Umbrae labelers (which have no public identity)
/// is a stranger there.
///
/// # Errors
///
/// The query failed.
pub async fn wire_member(pool: &sqlx::PgPool, did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM member m
                        WHERE m.did = $1 AND NOT m.disabled AND m.instance_role_id IS NOT NULL)
             OR EXISTS (SELECT 1 FROM member_effective e
                        JOIN labeler_identity i ON i.labeler_id = e.labeler_id
                                               AND i.side = 'public'
                        WHERE e.did = $1)",
    )
    .bind(did)
    .fetch_one(pool)
    .await
}

/// Whether `did` is on the moderation team: an effective
/// assignment on at least one moderation labeler.
///
/// # Errors
///
/// The query failed.
pub async fn on_moderation_team<'e>(
    conn: impl sqlx::PgExecutor<'e>,
    did: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM member_effective
                        WHERE did = $1 AND labeler_kind = 'moderation')",
    )
    .bind(did)
    .fetch_one(conn)
    .await
}

/// The caller's grants on the primary.
///
/// # Errors
///
/// The query failed.
pub async fn lookup(pool: &sqlx::PgPool, did: &str) -> Result<Option<Grants>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    grants_on(&mut conn, did, PRIMARY).await
}

/// Admit a verified caller to method `nsid`: its grants when it is a member
/// on the labeler; `None` for a non-member calling one of
/// [`NON_MEMBER_METHODS`]; else the `401`.
///
/// # Errors
///
/// `401 AuthenticationRequired` for a non-member on any other method;
/// `500` when the lookup fails.
pub async fn admit(
    pool: &sqlx::PgPool,
    iss: &str,
    nsid: &str,
) -> Result<Option<Grants>, XrpcError> {
    admit_on(pool, iss, nsid, PRIMARY).await
}

/// [`admit`] on labeler `labeler_id` (the origin's): the
/// caller's effective grants there.
///
/// # Errors
///
/// As [`admit`].
pub async fn admit_on(
    pool: &sqlx::PgPool,
    iss: &str,
    nsid: &str,
    labeler_id: i64,
) -> Result<Option<Grants>, XrpcError> {
    let found = async {
        let mut conn = pool.acquire().await?;
        grants_on(&mut conn, iss, labeler_id).await
    }
    .await;
    match found {
        Ok(Some(g)) => Ok(Some(g)),
        Ok(None) if non_member_may_call(nsid) => Ok(None),
        Ok(None) => Err(XrpcError::authentication_required()),
        Err(e) => Err(crate::error::Error::from(e).to_xrpc()),
    }
}

/// Give `did` the built-in `role` on the primary, creating its roster row,
/// re-enabling it and clearing the primary's `disabled` flag, with no
/// hierarchy and no audit row: the fixtures' member. The operator's command
/// is [`crate::model::team`]'s, which writes the audit row.
///
/// # Errors
///
/// The statement failed.
pub async fn add_member(pool: &sqlx::PgPool, did: &str, role: Role) -> Result<(), sqlx::Error> {
    let mut tx = crate::db::begin(pool).await?;
    sqlx::query(
        "INSERT INTO member (did, disabled, last_updated_by, created_at, updated_at)
         VALUES ($1, false, 'operator', clock_timestamp(), clock_timestamp())
         ON CONFLICT (did) DO UPDATE
           SET disabled = false, last_updated_by = 'operator', updated_at = clock_timestamp()",
    )
    .bind(did)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at,
                                  created_at)
         SELECT $1, $2, r.id, false, 'operator', clock_timestamp(), clock_timestamp()
         FROM role r WHERE r.built_in = $3
         ON CONFLICT (member_did, labeler_id) DO UPDATE
           SET role_id = EXCLUDED.role_id, disabled = false, granted_by = 'operator',
               granted_at = EXCLUDED.granted_at",
    )
    .bind(did)
    .bind(PRIMARY)
    .bind(role.as_str())
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

#[cfg(test)]
mod tests;
