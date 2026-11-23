//! `tools.cairn.team.*` over HTTP: the
//! answers match the committed lexicons; skydeval's example roles; each
//! change needs its permission and the hierarchy; refusals write nothing.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::clients::lexicon::Lexicons;
use crate::xrpc::tests::env;

const TEAM_DOCS: [&str; 11] = [
    include_str!("../../lexicons/tools/cairn/team/defs.json"),
    include_str!("../../lexicons/tools/cairn/team/listPermissions.json"),
    include_str!("../../lexicons/tools/cairn/team/listRoles.json"),
    include_str!("../../lexicons/tools/cairn/team/createRole.json"),
    include_str!("../../lexicons/tools/cairn/team/updateRole.json"),
    include_str!("../../lexicons/tools/cairn/team/reorderRoles.json"),
    include_str!("../../lexicons/tools/cairn/team/deleteRole.json"),
    include_str!("../../lexicons/tools/cairn/team/listAssignments.json"),
    include_str!("../../lexicons/tools/cairn/team/setAssignment.json"),
    include_str!("../../lexicons/tools/cairn/team/setWireDefault.json"),
    include_str!("../../lexicons/tools/cairn/team/getViewer.json"),
];

fn lex() -> Lexicons {
    Lexicons::from_docs(&TEAM_DOCS).unwrap()
}

async fn changes(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM config_change")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn instance(pool: &PgPool, did: &str, built_in: &str) {
    sqlx::query(
        "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE built_in = $2)
         WHERE did = $1",
    )
    .bind(did)
    .bind(built_in)
    .execute(pool)
    .await
    .unwrap();
}

/// The reads: any member; a non-member is refused; the answers validate.
#[crate::testing::cairn_test]
async fn reads_are_for_members_and_match_the_lexicons(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let outsider = e.issuer("did:plc:outsiderzaaaaaaaaaaaaaaa");
    let lex = lex();
    for nsid in [LIST_PERMISSIONS, LIST_ROLES, GET_VIEWER] {
        let (s, b) = e.get(nsid, "", Some(&t)).await;
        assert_eq!(s, 200, "{nsid} {b}");
        lex.validate_output(nsid, &b)
            .unwrap_or_else(|e| panic!("{nsid}: {e}"));
        assert_eq!(e.get(nsid, "", Some(&outsider)).await.0, 401, "{nsid}");
    }
    let (_, b) = e.get(LIST_PERMISSIONS, "", Some(&t)).await;
    assert_eq!(b["permissions"].as_array().unwrap().len(), 37);
    let (_, v) = e.get(GET_VIEWER, "", Some(&t)).await;
    assert_eq!(
        v["labelers"][0]["ozoneToken"],
        "tools.ozone.team.defs#roleTriage"
    );
    // Assignments: cases.view on the labeler, not the whole instance.
    let (s, b) = e
        .get(LIST_ASSIGNMENTS, "labeler=did:web:mod.example", Some(&t))
        .await;
    assert_eq!(s, 200, "{b}");
    lex.validate_output(LIST_ASSIGNMENTS, &b).unwrap();
    assert_eq!(
        b["assignments"][0]["member"],
        "did:plc:triagezaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(e.get(LIST_ASSIGNMENTS, "", Some(&t)).await.0, 401);
}

/// skydeval's example roles through the API; an "admin"
/// cannot edit roles or tick what it lacks; a role editor's token caps it;
/// nobody assigns to themselves; every change is a `config_change` row and
/// the chain verifies; refusals write nothing.
#[crate::testing::cairn_test]
async fn role_changes_follow_permissions_and_the_hierarchy(pool: PgPool) {
    let e = env(&pool).await;
    let owner = e
        .member("did:plc:ownerzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    instance(&pool, "did:plc:ownerzaaaaaaaaaaaaaaaaaa", "owner").await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    instance(&pool, "did:plc:adminzaaaaaaaaaaaaaaaaaa", "admin").await;
    e.member("did:plc:targetzaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let lex = lex();
    // skydeval's "admin": everything but instance.labelers, instance.roles
    // and the three labeler setup permissions.
    let perms: Vec<&str> = crate::auth::roles::Permission::ALL
        .iter()
        .map(|p| p.id())
        .filter(|p| {
            !matches!(
                *p,
                "instance.labelers"
                    | "instance.roles"
                    | "labeler.setup"
                    | "labeler.definitions"
                    | "labeler.publish"
            )
        })
        .collect();
    let (s, made) = e
        .post(
            CREATE_ROLE,
            &json!({"name": "admin2", "permissions": perms}),
            Some(&owner),
        )
        .await;
    assert_eq!(s, 200, "{made}");
    lex.validate_output(CREATE_ROLE, &made).unwrap();
    assert_eq!(
        made["ozoneToken"], "tools.ozone.team.defs#roleAdmin",
        "suggested"
    );
    let (s, fourth) = e
        .post(
            CREATE_ROLE,
            &json!({"name": "watcher", "permissions": ["cases.view", "cases.triage"]}),
            Some(&owner),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(fourth["ozoneToken"], "tools.ozone.team.defs#roleTriage");
    let before = changes(&pool).await;
    // The built-in admin holds no instance.roles: 401 naming it.
    let (s, b) = e
        .post(
            CREATE_ROLE,
            &json!({"name": "x", "permissions": []}),
            Some(&admin),
        )
        .await;
    assert_eq!(s, 401);
    assert!(
        b["message"].as_str().unwrap().contains("instance.roles"),
        "{b}"
    );
    // Never yourself.
    let (s, b) = e
        .post(
            SET_ASSIGNMENT,
            &json!({"member": "did:plc:adminzaaaaaaaaaaaaaaaaaa"}),
            Some(&admin),
        )
        .await;
    assert_eq!((s, b["error"].as_str()), (400, Some("RoleRankRefused")));
    // An admin cannot give a role at its rank on the labeler.
    let admin_role: i64 = sqlx::query_scalar("SELECT id FROM role WHERE built_in = 'admin'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (s, b) = e
        .post(
            SET_ASSIGNMENT,
            &json!({"member": "did:plc:targetzaaaaaaaaaaaaaaaaa", "labeler": "did:web:mod.example", "role": admin_role}),
            Some(&admin),
        )
        .await;
    assert_eq!((s, b["error"].as_str()), (400, Some("RoleRankRefused")));
    assert_eq!(changes(&pool).await, before, "no rows on refusal");
    // Within its powers: the fourth role for the target on the primary.
    let (s, b) = e
        .post(
            SET_ASSIGNMENT,
            &json!({"member": "did:plc:targetzaaaaaaaaaaaaaaaaa", "labeler": "did:web:mod.example", "role": fourth["id"]}),
            Some(&admin),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(changes(&pool).await, before + 1);
    // The owner renames and reorders; the wire default moves to admin2.
    let (s, _) = e
        .post(
            UPDATE_ROLE,
            &json!({"id": fourth["id"], "name": "watchers"}),
            Some(&owner),
        )
        .await;
    assert_eq!(s, 200);
    let (s, b) = e
        .post(
            SET_WIRE_DEFAULT,
            &json!({"token": "tools.ozone.team.defs#roleAdmin", "role": made["id"]}),
            Some(&owner),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    let (_, roles) = e.get(LIST_ROLES, "", Some(&owner)).await;
    let below: Vec<Value> = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["rank"].as_i64().unwrap() > 0)
        .map(|r| r["id"].clone())
        .rev()
        .collect();
    let (s, b) = e
        .post(REORDER_ROLES, &json!({"ids": below}), Some(&owner))
        .await;
    assert_eq!(s, 200, "{b}");
    let (s, _) = e
        .post(DELETE_ROLE, &json!({"id": made["id"]}), Some(&owner))
        .await;
    assert_eq!(s, 200);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// A role editor whose instance role's token is roleModerator cannot create
/// a roleAdmin-token role.
#[crate::testing::cairn_test]
async fn a_moderator_token_editor_cannot_make_an_admin_token_role(pool: PgPool) {
    let e = env(&pool).await;
    let owner = e
        .member("did:plc:ownerzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    instance(&pool, "did:plc:ownerzaaaaaaaaaaaaaaaaaa", "owner").await;
    let (s, editor) = e
        .post(
            CREATE_ROLE,
            &json!({"name": "editor", "permissions": ["instance.roles", "cases.triage"],
                    "ozoneToken": "tools.ozone.team.defs#roleModerator", "rank": 1}),
            Some(&owner),
        )
        .await;
    assert_eq!(s, 200, "{editor}");
    let ed = e
        .member("did:plc:editorzaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    sqlx::query("UPDATE member SET instance_role_id = $2 WHERE did = $1")
        .bind("did:plc:editorzaaaaaaaaaaaaaaaaa")
        .bind(editor["id"].as_i64().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let before = changes(&pool).await;
    let (s, b) = e
        .post(
            CREATE_ROLE,
            &json!({"name": "big", "permissions": ["cases.triage"],
                    "ozoneToken": "tools.ozone.team.defs#roleAdmin"}),
            Some(&ed),
        )
        .await;
    assert_eq!((s, b["error"].as_str()), (400, Some("TokenNotHeld")), "{b}");
    assert_eq!(changes(&pool).await, before);
}
