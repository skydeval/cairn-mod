use super::*;
use crate::auth::roles::{ADMIN_PERMS, add_member, lookup};

const OWNER_DID: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
const ADMIN: &str = "did:plc:adminzaaaaaaaaaaaaaaaaaa";
const ADMIN2: &str = "did:plc:admin2zaaaaaaaaaaaaaaaaa";
const MODERATOR: &str = "did:plc:modzaaaaaaaaaaaaaaaaaaaa";
const TRIAGE: &str = "did:plc:triagezaaaaaaaaaaaaaaaaa";

async fn id_of(pool: &PgPool, built_in: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM role WHERE built_in = $1")
        .bind(built_in)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The import's state: admins hold `admin` on the primary and as
/// instance role; plus one owner.
async fn team(pool: &PgPool) {
    add_member(pool, ADMIN, Role::Admin).await.unwrap();
    add_member(pool, ADMIN2, Role::Admin).await.unwrap();
    add_member(pool, MODERATOR, Role::Moderator).await.unwrap();
    add_member(pool, TRIAGE, Role::Triage).await.unwrap();
    let admin = id_of(pool, "admin").await;
    sqlx::query("UPDATE member SET instance_role_id = $1 WHERE did IN ($2, $3)")
        .bind(admin)
        .bind(ADMIN)
        .bind(ADMIN2)
        .execute(pool)
        .await
        .unwrap();
    name_owner(pool, OWNER_DID).await.unwrap();
}

type Snapshot = (
    i64,
    Vec<(String, i64, Option<i64>, bool)>,
    Vec<(String, bool, Option<i64>)>,
    i64,
);

/// What a refusal must leave as it was.
async fn snapshot(pool: &PgPool) -> Snapshot {
    let changes: i64 = sqlx::query_scalar("SELECT count(*) FROM config_change")
        .fetch_one(pool)
        .await
        .unwrap();
    let mr = sqlx::query_as(
        "SELECT member_did, labeler_id, role_id, disabled FROM member_role ORDER BY 1, 2",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let m = sqlx::query_as("SELECT did, disabled, instance_role_id FROM member ORDER BY did")
        .fetch_all(pool)
        .await
        .unwrap();
    let roles: i64 = sqlx::query_scalar("SELECT count(*) FROM role")
        .fetch_one(pool)
        .await
        .unwrap();
    (changes, mr, m, roles)
}

fn error_of<T: std::fmt::Debug>(r: Result<T, TeamError>) -> String {
    match r.unwrap_err() {
        TeamError::Refused(e) => e.body().error.to_string(),
        TeamError::Tx(e) => panic!("{e}"),
    }
}

async fn on_labeler(
    pool: &PgPool,
    actor: Actor<'_>,
    target: &str,
    change: LabelerChange,
) -> Result<(), TeamError> {
    let mut tx = begin(pool).await.unwrap();
    let r = set_labeler(&mut tx, actor, target, roles::PRIMARY, change).await;
    finish(tx, r).await
}

async fn instance(
    pool: &PgPool,
    actor: Actor<'_>,
    target: &str,
    role: Option<i64>,
) -> Result<(), TeamError> {
    let mut tx = begin(pool).await.unwrap();
    let r = set_instance_role(&mut tx, actor, target, role, false).await;
    finish(tx, r).await
}

async fn disable(pool: &PgPool, actor: Actor<'_>, target: &str, d: bool) -> Result<(), TeamError> {
    let mut tx = begin(pool).await.unwrap();
    let r = set_disabled(&mut tx, actor, target, d).await;
    finish(tx, r).await
}

fn flag(d: bool) -> LabelerChange {
    LabelerChange {
        disabled: Some(d),
        ..LabelerChange::default()
    }
}

fn give(role: i64) -> LabelerChange {
    LabelerChange {
        role: Some(Some(role)),
        ..LabelerChange::default()
    }
}

/// A built-in admin cannot disable an owner or another admin;
/// an owner can; nobody acts on themselves; refusals write nothing.
#[crate::testing::cairn_test]
async fn the_hierarchy_protects_equals_owners_and_yourself(pool: PgPool) {
    team(&pool).await;
    let before = snapshot(&pool).await;
    let admin = Actor::Member(ADMIN);
    assert_eq!(
        error_of(on_labeler(&pool, admin, ADMIN2, flag(true)).await),
        "RoleRankRefused"
    );
    assert_eq!(
        error_of(disable(&pool, admin, ADMIN2, true).await),
        "RoleRankRefused"
    );
    assert_eq!(
        error_of(disable(&pool, admin, OWNER_DID, true).await),
        "RoleRankRefused"
    );
    assert_eq!(
        error_of(on_labeler(&pool, admin, OWNER_DID, flag(true)).await),
        "RoleRankRefused"
    );
    let owner_role = id_of(&pool, "owner").await;
    let admin_role = id_of(&pool, "admin").await;
    assert_eq!(
        error_of(instance(&pool, admin, MODERATOR, Some(admin_role)).await),
        "RoleRankRefused",
        "an admin cannot make another member admin"
    );
    assert_eq!(
        error_of(on_labeler(&pool, admin, MODERATOR, give(admin_role)).await),
        "RoleRankRefused"
    );
    assert_eq!(
        error_of(instance(&pool, Actor::Member(OWNER_DID), MODERATOR, Some(owner_role)).await),
        "RoleRankRefused",
        "no API creates an owner"
    );
    // Never yourself, whatever your rank.
    assert_eq!(
        error_of(on_labeler(&pool, admin, ADMIN, flag(true)).await),
        "RoleRankRefused"
    );
    assert_eq!(
        error_of(disable(&pool, Actor::Member(OWNER_DID), OWNER_DID, true).await),
        "RoleRankRefused"
    );
    let moderator_role = id_of(&pool, "moderator").await;
    assert_eq!(
        error_of(on_labeler(&pool, admin, ADMIN, give(moderator_role)).await),
        "RoleRankRefused"
    );
    // A moderator has no team.assign: 401.
    let e = on_labeler(&pool, Actor::Member(MODERATOR), TRIAGE, flag(true))
        .await
        .unwrap_err()
        .to_xrpc();
    assert_eq!(e.status().as_u16(), 401);
    assert_eq!(snapshot(&pool).await, before, "no rows on refusal");
    // Below: an admin may act on a moderator; an owner on an admin.
    on_labeler(&pool, admin, MODERATOR, flag(true))
        .await
        .unwrap();
    assert_eq!(lookup(&pool, MODERATOR).await.unwrap(), None);
    on_labeler(&pool, admin, TRIAGE, give(moderator_role))
        .await
        .unwrap();
    assert_eq!(
        lookup(&pool, TRIAGE).await.unwrap(),
        Some(Role::Moderator.into())
    );
    disable(&pool, Actor::Member(OWNER_DID), ADMIN2, true)
        .await
        .unwrap();
    assert_eq!(lookup(&pool, ADMIN2).await.unwrap(), None);
    let kinds: Vec<(String, String)> =
        sqlx::query_as("SELECT actor, kind FROM config_change ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        kinds[1..],
        [
            (ADMIN.to_owned(), "assignment_disabled".to_owned()),
            (ADMIN.to_owned(), "assignment_set".to_owned()),
            (OWNER_DID.to_owned(), "member_disabled".to_owned()),
        ]
    );
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// A role given carries no labeler permission the actor lacks on
/// L, and no stronger token.
#[crate::testing::cairn_test]
async fn assignments_are_capped_by_the_actors_permissions_and_token(pool: PgPool) {
    team(&pool).await;
    // A custom "lead" role above moderator with team.assign but not
    // takedowns.feedgen; an "elevated" role below it holding feedgen.
    let lead_perms = MODERATOR_FOR_TEST.union(Perms::of(&[Permission::TeamAssign]));
    let mut tx = begin(&pool).await.unwrap();
    let lead = create_role(
        &mut tx,
        Actor::Operator,
        &NewRole {
            name: "lead".into(),
            perms: lead_perms,
            token: Some(Role::Moderator),
            rank: Some(2),
        },
    )
    .await
    .unwrap();
    let elevated = create_role(
        &mut tx,
        Actor::Operator,
        &NewRole {
            name: "elevated".into(),
            perms: Perms::of(&[Permission::TakedownsFeedgen]),
            token: Some(Role::Moderator),
            rank: None,
        },
    )
    .await
    .unwrap();
    let strong = create_role(
        &mut tx,
        Actor::Operator,
        &NewRole {
            name: "strong".into(),
            perms: Perms::of(&[Permission::CasesTriage]),
            token: Some(Role::Admin),
            rank: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    on_labeler(&pool, Actor::Operator, MODERATOR, give(lead.id))
        .await
        .unwrap();
    let before = snapshot(&pool).await;
    let lead_actor = Actor::Member(MODERATOR);
    assert_eq!(
        error_of(on_labeler(&pool, lead_actor, TRIAGE, give(elevated.id)).await),
        "PermissionNotHeld"
    );
    assert_eq!(
        error_of(on_labeler(&pool, lead_actor, TRIAGE, give(strong.id)).await),
        "TokenNotHeld"
    );
    assert_eq!(snapshot(&pool).await, before, "no rows on refusal");
    let triage_role = id_of(&pool, "triage").await;
    // `moderator` sits below `lead` now, and its permissions are lead's.
    let moderator_role = id_of(&pool, "moderator").await;
    on_labeler(&pool, lead_actor, TRIAGE, give(moderator_role))
        .await
        .unwrap();
    on_labeler(&pool, lead_actor, TRIAGE, give(triage_role))
        .await
        .unwrap();
}

const MODERATOR_FOR_TEST: Perms = crate::auth::roles::MODERATOR_PERMS;

/// Editing roles and tokens: an editor whose instance
/// role's token is roleModerator cannot create, retoken or assign a
/// roleAdmin-token role; nor tick a permission it lacks; nor edit at or
/// above its rank; the owner role is never edited.
#[crate::testing::cairn_test]
async fn role_editing_follows_the_hierarchy(pool: PgPool) {
    team(&pool).await;
    // An editor: an instance role with instance.roles, token roleModerator.
    let mut tx = begin(&pool).await.unwrap();
    let editor_perms = MODERATOR_FOR_TEST.union(Perms::of(&[
        Permission::InstanceRoles,
        Permission::InstanceMembers,
        Permission::TeamAssign,
    ]));
    let editor = create_role(
        &mut tx,
        Actor::Operator,
        &NewRole {
            name: "editor".into(),
            perms: editor_perms,
            token: Some(Role::Moderator),
            rank: Some(2),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    instance(&pool, Actor::Operator, TRIAGE, Some(editor.id))
        .await
        .unwrap();
    let me = Actor::Member(TRIAGE);
    let before = snapshot(&pool).await;
    let attempt = |new: NewRole| {
        let pool = pool.clone();
        async move {
            let mut tx = begin(&pool).await.unwrap();
            let r = create_role(&mut tx, me, &new).await;
            finish(tx, r).await
        }
    };
    assert_eq!(
        error_of(
            attempt(NewRole {
                name: "x".into(),
                perms: Perms::of(&[Permission::CasesTriage]),
                token: Some(Role::Admin),
                rank: None,
            })
            .await
        ),
        "TokenNotHeld"
    );
    assert_eq!(
        error_of(
            attempt(NewRole {
                name: "x".into(),
                perms: Perms::of(&[Permission::TakedownsFeedgen]),
                token: None,
                rank: None,
            })
            .await
        ),
        "PermissionNotHeld"
    );
    assert_eq!(
        error_of(
            attempt(NewRole {
                name: "x".into(),
                perms: Perms::NONE,
                token: None,
                rank: Some(1),
            })
            .await
        ),
        "RoleRankRefused"
    );
    let admin_role = id_of(&pool, "admin").await;
    let owner_role = id_of(&pool, "owner").await;
    for (id, patch, want) in [
        (
            admin_role,
            RolePatch {
                name: Some("boss".into()),
                ..RolePatch::default()
            },
            "RoleRankRefused",
        ),
        (
            owner_role,
            RolePatch {
                name: Some("boss".into()),
                ..RolePatch::default()
            },
            "RoleRankRefused",
        ),
        (
            editor.id,
            RolePatch {
                name: Some("boss".into()),
                ..RolePatch::default()
            },
            "RoleRankRefused",
        ),
    ] {
        let mut tx = begin(&pool).await.unwrap();
        let r = update_role(&mut tx, me, id, &patch).await;
        assert_eq!(error_of(finish(tx, r).await), want, "{id}");
    }
    let moderator_role = id_of(&pool, "moderator").await;
    let mut tx = begin(&pool).await.unwrap();
    let r = update_role(
        &mut tx,
        me,
        moderator_role,
        &RolePatch {
            token: Some(Role::Admin),
            ..RolePatch::default()
        },
    )
    .await;
    // A built-in's token is fixed, whoever asks.
    assert_eq!(error_of(finish(tx, r).await), "InvalidRequest");
    // Assigning a roleAdmin-token role (the built-in admin ranks above the
    // editor anyway; a lower one with roleAdmin):
    let mut tx = begin(&pool).await.unwrap();
    let low_admin = create_role(
        &mut tx,
        Actor::Operator,
        &NewRole {
            name: "low admin".into(),
            perms: Perms::NONE,
            token: Some(Role::Admin),
            rank: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let before_assign = snapshot(&pool).await;
    assert_eq!(
        error_of(instance(&pool, me, MODERATOR, Some(low_admin.id)).await),
        "TokenNotHeld"
    );
    assert_eq!(
        error_of(on_labeler(&pool, me, MODERATOR, give(low_admin.id)).await),
        "TokenNotHeld"
    );
    assert_eq!(snapshot(&pool).await, before_assign, "no rows on refusal");
    assert_eq!(before.0 + 1, before_assign.0, "only the operator's create");
    // Within its powers: create, rename, retoken down, reorder, delete.
    let made = attempt(NewRole {
        name: "watcher".into(),
        perms: Perms::of(&[Permission::Stats]),
        token: None,
        rank: None,
    })
    .await
    .unwrap();
    assert_eq!(made.token, Role::Triage, "the suggested token");
    assert!(made.perms.has(Permission::CasesView), "always held");
    let mut tx = begin(&pool).await.unwrap();
    update_role(
        &mut tx,
        me,
        made.id,
        &RolePatch {
            name: Some("watchers".into()),
            ..RolePatch::default()
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let below: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM role WHERE rank > $1 ORDER BY rank DESC")
            .bind(editor.rank)
            .fetch_all(&pool)
            .await
            .unwrap();
    let mut tx = begin(&pool).await.unwrap();
    reorder_roles(&mut tx, me, &below).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = begin(&pool).await.unwrap();
    assert_eq!(
        error_of(reorder_roles(&mut tx, me, &below[1..]).await),
        "InvalidRequest"
    );
    tx.rollback().await.unwrap();
    let kinds: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM config_change WHERE actor = $1 ORDER BY id")
            .bind(TRIAGE)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(kinds, ["role_created", "role_renamed", "role_reordered"]);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// Deleting a role: its assignments go (a flag stays), and a wire
/// default it was leaves its token with none.
#[crate::testing::cairn_test]
async fn deleting_a_role_removes_its_assignments(pool: PgPool) {
    team(&pool).await;
    let moderator_role = id_of(&pool, "moderator").await;
    disable(&pool, Actor::Operator, TRIAGE, false)
        .await
        .unwrap();
    on_labeler(&pool, Actor::Operator, TRIAGE, give(moderator_role))
        .await
        .unwrap();
    on_labeler(&pool, Actor::Operator, TRIAGE, flag(true))
        .await
        .unwrap();
    let mut tx = begin(&pool).await.unwrap();
    delete_role(&mut tx, Actor::Member(OWNER_DID), moderator_role)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let rows: Vec<(String, Option<i64>, bool)> = sqlx::query_as(
        "SELECT member_did, role_id, disabled FROM member_role WHERE member_did IN ($1, $2)
         ORDER BY 1",
    )
    .bind(MODERATOR)
    .bind(TRIAGE)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows, [(TRIAGE.to_owned(), None, true)]);
    assert_eq!(lookup(&pool, MODERATOR).await.unwrap(), None);
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        wire_default(&mut conn, Role::Moderator).await.unwrap(),
        None
    );
    let mut tx = begin(&pool).await.unwrap();
    let owner_role = id_of(&pool, "owner").await;
    assert_eq!(
        error_of(delete_role(&mut tx, Actor::Operator, owner_role).await),
        "RoleRankRefused"
    );
    tx.rollback().await.unwrap();
    // A wire default names only a role carrying the token.
    let admin_role = id_of(&pool, "admin").await;
    let mut tx = begin(&pool).await.unwrap();
    assert_eq!(
        error_of(
            set_wire_default(&mut tx, Actor::Operator, Role::Moderator, Some(admin_role)).await
        ),
        "InvalidRequest"
    );
    tx.rollback().await.unwrap();
}

/// A member's `created_at` on a labeler is the first grant's: a role edit,
/// a flag and the operator's re-add move `granted_at` and leave it.
#[crate::testing::cairn_test]
async fn a_role_edit_keeps_the_rows_created_at(pool: PgPool) {
    team(&pool).await;
    let first = chrono::DateTime::parse_from_rfc3339("2020-01-02T03:04:05Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    sqlx::query(
        "UPDATE member_role SET created_at = $2, granted_at = $2
         WHERE member_did = $1 AND labeler_id = 1",
    )
    .bind(TRIAGE)
    .bind(first)
    .execute(&pool)
    .await
    .unwrap();
    type Times = (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>);
    let times = || {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, Times>(
                "SELECT created_at, granted_at FROM member_role
                 WHERE member_did = $1 AND labeler_id = 1",
            )
            .bind(TRIAGE)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let moderator_role = id_of(&pool, "moderator").await;
    on_labeler(&pool, Actor::Operator, TRIAGE, give(moderator_role))
        .await
        .unwrap();
    let (created, granted) = times().await;
    assert_eq!(created, first, "a role edit");
    assert!(granted > first, "the edit is a new grant");
    on_labeler(&pool, Actor::Operator, TRIAGE, flag(true))
        .await
        .unwrap();
    assert_eq!(times().await.0, first, "a flag");
    add_member(&pool, TRIAGE, Role::Triage).await.unwrap();
    assert_eq!(times().await.0, first, "the operator's re-add");
    // A new row takes its insert time.
    let before: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    add_member(&pool, "did:plc:newzaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await
        .unwrap();
    let created: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT created_at FROM member_role WHERE member_did = $1 AND labeler_id = 1",
    )
    .bind("did:plc:newzaaaaaaaaaaaaaaaaaaaa")
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(created >= before);
}

fn refusal_of(r: Result<(), TeamError>) -> XrpcError {
    match r.unwrap_err() {
        TeamError::Refused(e) => e,
        TeamError::Tx(e) => panic!("{e}"),
    }
}

/// A member without the permission gets one answer for a roster DID, a
/// DID that is not on the roster, an unknown role id and an unknown
/// labeler id, and nothing is written.
#[crate::testing::cairn_test]
async fn the_permission_comes_before_the_target(pool: PgPool) {
    team(&pool).await;
    let before = snapshot(&pool).await;
    let moderator = Actor::Member(MODERATOR);
    let triage = id_of(&pool, "triage").await;
    const STRANGER: &str = "did:plc:strangerzaaaaaaaaaaaaaaa";
    const NO_ROLE: i64 = 987_654;
    const NO_LABELER: i64 = 876_543;

    let mut seen = Vec::new();
    for (target, role) in [
        (TRIAGE, Some(triage)),
        (STRANGER, Some(triage)),
        (TRIAGE, Some(NO_ROLE)),
        (STRANGER, Some(NO_ROLE)),
        (TRIAGE, None),
        (STRANGER, None),
    ] {
        seen.push(refusal_of(instance(&pool, moderator, target, role).await));
        seen.push(refusal_of(disable(&pool, moderator, target, true).await));
    }
    for labeler in [roles::PRIMARY, NO_LABELER] {
        for (target, role) in [
            (TRIAGE, Some(Some(triage))),
            (STRANGER, Some(Some(triage))),
            (TRIAGE, Some(Some(NO_ROLE))),
            (STRANGER, Some(Some(NO_ROLE))),
            (TRIAGE, Some(None)),
            (STRANGER, None),
        ] {
            let mut tx = begin(&pool).await.unwrap();
            let change = LabelerChange {
                role,
                disabled: Some(true),
                create: true,
            };
            let r = set_labeler(&mut tx, moderator, target, labeler, change).await;
            seen.push(refusal_of(finish(tx, r).await));
        }
    }
    let instance_scope = &seen[0];
    assert_eq!(instance_scope.status().as_u16(), 401);
    for e in seen.iter().take(12) {
        assert_eq!(e, instance_scope);
    }
    // Per labeler id: the caller's own grants decide the wording, never
    // the target or the role.
    for group in seen[12..].chunks(6) {
        assert_eq!(group[0].status().as_u16(), 401);
        for e in group {
            assert_eq!(e, &group[0]);
        }
    }
    assert_eq!(snapshot(&pool).await, before);
}

/// Naming a disabled member the owner enables them: the owner can act.
#[crate::testing::cairn_test]
async fn naming_a_disabled_member_the_owner_enables_them(pool: PgPool) {
    name_owner(&pool, TRIAGE).await.unwrap();
    sqlx::query("UPDATE member SET disabled = true, instance_role_id = NULL WHERE did = $1")
        .bind(TRIAGE)
        .execute(&pool)
        .await
        .unwrap();
    name_owner(&pool, TRIAGE).await.unwrap();
    let (disabled, role): (bool, Option<i64>) =
        sqlx::query_as("SELECT disabled, instance_role_id FROM member WHERE did = $1")
            .bind(TRIAGE)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!disabled);
    assert_eq!(role, Some(id_of(&pool, "owner").await));
}

/// A twin's or a labels-only labeler's DID is never a member.
#[crate::testing::cairn_test]
async fn identity_dids_are_refused_as_members(pool: PgPool) {
    test_import_identities(&pool).await;
    let triage = id_of(&pool, "triage").await;
    let add = |did: &'static str| {
        let pool = pool.clone();
        async move {
            on_labeler(
                &pool,
                Actor::Operator,
                did,
                LabelerChange {
                    role: Some(Some(triage)),
                    disabled: None,
                    create: true,
                },
            )
            .await
        }
    };
    assert_eq!(
        error_of(add("did:web:labels-kryphocron.mod.example").await),
        "InvalidRequest"
    );
    add("did:web:mod.example").await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    assert!(
        is_service_owner(&mut conn, "did:web:mod.example")
            .await
            .unwrap()
    );
    assert!(
        !is_service_owner(&mut conn, "did:web:labels-kryphocron.mod.example")
            .await
            .unwrap()
    );
}

/// The member import, and that it runs once.
#[crate::testing::cairn_test]
async fn the_import_of_todays_roles(pool: PgPool) {
    use crate::model::labeler::import::{MembersImported, import_members};
    // Rows as the outgoing binary writes them.
    for (did, role, disabled) in [
        (ADMIN, "admin", false),
        (ADMIN2, "admin", true),
        (MODERATOR, "moderator", true),
        (TRIAGE, "triage", false),
    ] {
        sqlx::query(
            "INSERT INTO member (did, role, disabled, created_at, updated_at)
             VALUES ($1, $2, $3, clock_timestamp(), clock_timestamp())",
        )
        .bind(did)
        .bind(role)
        .bind(disabled)
        .execute(&pool)
        .await
        .unwrap();
    }
    // An owner named before the import keeps owner.
    name_owner(&pool, TRIAGE).await.unwrap();
    let m = import_members(&pool).await.unwrap().unwrap();
    assert_eq!(
        m,
        MembersImported {
            roles: 4,
            instance_admins: 1,
            disabled_moved: 2,
        }
    );
    assert_eq!(import_members(&pool).await.unwrap(), None, "once");
    let admin = lookup(&pool, ADMIN).await.unwrap().unwrap();
    assert_eq!(
        admin.perms, ADMIN_PERMS,
        "an enabled admin keeps instance.members"
    );
    let mut conn = pool.acquire().await.unwrap();
    assert!(
        roles::instance_grants(&mut conn, ADMIN)
            .await
            .unwrap()
            .is_some()
    );
    // Disabled before: flagged on the primary, no instance role, the
    // roster-wide flag cleared, and no sign-in anywhere.
    for did in [ADMIN2, MODERATOR] {
        assert_eq!(lookup(&pool, did).await.unwrap(), None, "{did}");
        assert!(!roles::can_sign_in(&pool, did).await.unwrap(), "{did}");
        let (disabled, instance): (bool, Option<i64>) =
            sqlx::query_as("SELECT disabled, instance_role_id FROM member WHERE did = $1")
                .bind(did)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!((disabled, instance), (false, None), "{did}");
    }
    // A re-enable on the primary gives back the labeler-1 admin role only.
    on_labeler(&pool, Actor::Operator, ADMIN2, flag(false))
        .await
        .unwrap();
    let back = lookup(&pool, ADMIN2).await.unwrap().unwrap();
    assert_eq!(back.perms, ADMIN_PERMS.labeler_scope());
    let owner: String = sqlx::query_scalar(
        "SELECT r.built_in FROM member m JOIN role r ON r.id = m.instance_role_id WHERE m.did = $1",
    )
    .bind(TRIAGE)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(owner, "owner");
    assert!(
        crate::model::labeler::import::owner_on_primary(&pool)
            .await
            .unwrap()
    );
    let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM config_change ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(
        kinds,
        ["owner_named", "members_imported", "assignment_enabled"]
    );
}

/// A role editor holding `instance.roles` as an instance role of token
/// `token`, ranked just above the roles it may edit.
async fn editor_with_token(pool: &PgPool, did: &str, token: Role) -> RoleRow {
    let mut tx = begin(pool).await.unwrap();
    let editor = create_role(
        &mut tx,
        Actor::Operator,
        &NewRole {
            name: format!("editor {}", token.as_str()),
            perms: Perms::of(&[Permission::InstanceRoles, Permission::CasesTriage]),
            token: Some(token),
            rank: Some(2),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    add_member(pool, did, Role::Triage).await.unwrap();
    instance(pool, Actor::Operator, did, Some(editor.id))
        .await
        .unwrap();
    editor
}

async fn try_create(pool: &PgPool, me: &str, token: Option<Role>) -> Result<RoleRow, TeamError> {
    let mut tx = begin(pool).await.unwrap();
    let r = create_role(
        &mut tx,
        Actor::Member(me),
        &NewRole {
            name: format!("made by {me} {token:?}"),
            perms: Perms::NONE,
            token,
            rank: None,
        },
    )
    .await;
    finish(tx, r).await
}

/// Only an admin-token holder hands out the verifier token: a
/// moderator-token editor cannot name it, a verifier-token editor can name
/// no token and gets no suggestion, and nothing is written on a refusal.
#[crate::testing::cairn_test]
async fn only_an_admin_token_hands_out_the_verifier_token(pool: PgPool) {
    team(&pool).await;
    editor_with_token(&pool, "did:plc:modedzaaaaaaaaaaaaaaaaaa", Role::Moderator).await;
    editor_with_token(&pool, "did:plc:veredzaaaaaaaaaaaaaaaaaa", Role::Verifier).await;
    let before = snapshot(&pool).await;
    assert_eq!(
        error_of(
            try_create(
                &pool,
                "did:plc:modedzaaaaaaaaaaaaaaaaaa",
                Some(Role::Verifier)
            )
            .await
        ),
        "TokenNotHeld"
    );
    for token in [None, Some(Role::Triage), Some(Role::Verifier)] {
        assert_eq!(
            error_of(try_create(&pool, "did:plc:veredzaaaaaaaaaaaaaaaaaa", token).await),
            "TokenNotHeld",
            "{token:?}"
        );
    }
    assert_eq!(snapshot(&pool).await, before, "no rows on refusal");
    // The moderator-token editor's suggestion is still one it covers.
    let made = try_create(&pool, "did:plc:modedzaaaaaaaaaaaaaaaaaa", None)
        .await
        .unwrap();
    assert_eq!(made.token, Role::Triage);
    // The operator (an admin token) may create a verifier-token role.
    let mut tx = begin(&pool).await.unwrap();
    let v = create_role(
        &mut tx,
        Actor::Operator,
        &NewRole {
            name: "auditors".into(),
            perms: Perms::of(&[Permission::VerificationManage]),
            token: Some(Role::Verifier),
            rank: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(v.token, Role::Verifier);
    assert!(suggested_token(Perms::all(), Role::Verifier).is_none());
    assert_eq!(
        suggested_token(Perms::all(), Role::Admin),
        Some(Role::Admin)
    );
}

/// `cairn migrate`'s repair: built-ins whose tokens were changed get their
/// own back; the defaults that named them under another token are cleared
/// before any is restored; a default the operator pointed at another role
/// stands; a second run changes nothing.
#[crate::testing::cairn_test]
async fn the_builtin_tokens_are_reasserted(pool: PgPool) {
    let moderator = id_of(&pool, "moderator").await;
    let triage = id_of(&pool, "triage").await;
    // An operator's roleAdmin role holding the roleAdmin default.
    let mut tx = begin(&pool).await.unwrap();
    let theirs = create_role(
        &mut tx,
        Actor::Operator,
        &NewRole {
            name: "their admins".into(),
            perms: Perms::NONE,
            token: Some(Role::Admin),
            rank: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    for (sql, a, b) in [
        // moderator and triage swapped tokens before tokens were fixed, the
        // roleModerator default pointed at triage, roleTriage's cleared.
        (
            "UPDATE role SET ozone_token = $2 WHERE id = $1",
            moderator,
            "tools.ozone.team.defs#roleTriage",
        ),
        (
            "UPDATE role SET ozone_token = $2 WHERE id = $1",
            triage,
            "tools.ozone.team.defs#roleModerator",
        ),
        (
            "UPDATE ozone_wire_default SET role_id = $1 WHERE token = $2",
            triage,
            "tools.ozone.team.defs#roleModerator",
        ),
        (
            "UPDATE ozone_wire_default SET role_id = NULL WHERE token = $2 AND $1 > 0",
            1,
            "tools.ozone.team.defs#roleTriage",
        ),
        (
            "UPDATE ozone_wire_default SET role_id = $1 WHERE token = $2",
            theirs.id,
            "tools.ozone.team.defs#roleAdmin",
        ),
    ] {
        sqlx::query(sql)
            .bind(a)
            .bind(b)
            .execute(&pool)
            .await
            .unwrap();
    }
    let restored = reassert_builtin_tokens(&pool).await.unwrap();
    let mut names: Vec<&str> = restored.iter().map(|r| r.built_in.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["moderator", "triage"]);
    let defaults: Vec<(String, Option<i64>)> =
        sqlx::query_as("SELECT token, role_id FROM ozone_wire_default ORDER BY token")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        defaults,
        [
            ("tools.ozone.team.defs#roleAdmin".into(), Some(theirs.id)),
            (
                "tools.ozone.team.defs#roleModerator".into(),
                Some(moderator)
            ),
            ("tools.ozone.team.defs#roleTriage".into(), Some(triage)),
            (
                "tools.ozone.team.defs#roleVerifier".into(),
                Some(id_of(&pool, "verifier").await)
            ),
        ]
    );
    for (built_in, token) in [
        ("moderator", "tools.ozone.team.defs#roleModerator"),
        ("triage", "tools.ozone.team.defs#roleTriage"),
    ] {
        let t: String = sqlx::query_scalar("SELECT ozone_token FROM role WHERE built_in = $1")
            .bind(built_in)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(t, token, "{built_in}");
    }
    assert!(reassert_builtin_tokens(&pool).await.unwrap().is_empty());
}
