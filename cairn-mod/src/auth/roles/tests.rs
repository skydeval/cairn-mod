use super::*;

fn post() -> Subject {
    Subject::record("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1").unwrap()
}

fn feedgen() -> Subject {
    Subject::record("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.generator/hot").unwrap()
}

fn status(r: Result<Grants, XrpcError>) -> u16 {
    r.map_or_else(|e| e.status().as_u16(), |_| 200)
}

const ROLES: [Role; 3] = [Role::Triage, Role::Moderator, Role::Admin];

/// The gate matrix: every call site gives each built-in role, the verifier
/// included, the answer its column states (the three original roles the
/// answer they got before roles became rows), and the owner passes every
/// one.
#[test]
fn the_built_in_roles_reproduce_every_call_site() {
    for c in CALL_SITES {
        for r in Role::ALL {
            let want = c.passes.built_in(r, c.permission);
            let now = require(Some(Grants::from(r)), c.permission).is_ok();
            assert_eq!(now, want, "{} as {r}", c.site);
        }
        assert!(
            require(Some(Grants::owner()), c.permission).is_ok(),
            "{} as owner",
            c.site
        );
        assert_eq!(status(require(None, c.permission)), 401, "{}", c.site);
    }
    // Each of the seven permissions that came with the verifier role is held
    // by exactly the built-ins its sites list.
    for p in [
        Permission::VerificationManage,
        Permission::PrivacyView,
        Permission::Divert,
        Permission::AgeAssuranceOverride,
        Permission::AgeAssurancePurge,
        Permission::CredentialsRevoke,
        Permission::ChatContext,
    ] {
        for c in CALL_SITES.iter().filter(|c| c.permission == p) {
            assert!(matches!(c.passes, Passes::Held(_)), "{}", c.site);
        }
    }
    // And on the labeler alone (a built-in held as a labeler role, no
    // instance role): the labeler-scope permissions are the same.
    for r in ROLES {
        assert_eq!(
            built_in_perms(r).labeler_scope(),
            built_in_perms(r).minus(INSTANCE_SCOPE)
        );
    }
}

/// The Rust built-ins are the database's rows (0021 and 0023).
#[crate::testing::cairn_test]
async fn the_built_in_rows_hold_the_built_in_permissions(pool: sqlx::PgPool) {
    let rows: Vec<(String, Vec<String>, String, i32)> =
        sqlx::query_as("SELECT built_in, permissions, ozone_token, rank FROM role ORDER BY rank")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(rows.len(), 5);
    for (built_in, perms, token, rank) in rows {
        let set = Perms::from_ids(perms.iter().map(String::as_str));
        assert_eq!(
            set.ids().len(),
            perms.len(),
            "{built_in}: every id is known"
        );
        let (want, want_token, want_rank) = match built_in.as_str() {
            "owner" => (OWNER_PERMS, TOKEN_ADMIN, 0),
            "admin" => (ADMIN_PERMS, TOKEN_ADMIN, 1),
            "moderator" => (MODERATOR_PERMS, TOKEN_MODERATOR, 2),
            "triage" => (TRIAGE_PERMS, TOKEN_TRIAGE, 3),
            "verifier" => (VERIFIER_PERMS, TOKEN_VERIFIER, 4),
            other => panic!("{other}"),
        };
        assert_eq!(set, want, "{built_in}");
        assert_eq!(token, want_token, "{built_in}");
        assert_eq!(rank, want_rank, "{built_in}");
    }
}

/// `Role::ALL` holds every variant (a later one cannot be left out of the
/// role editor's options), and only an admin's token covers the verifier's.
#[test]
fn every_token_is_listed_and_only_an_admin_covers_the_verifier() {
    // An exhaustive match numbering the variants: a new one fails to compile
    // here until it gets the next number, and then fails the count below
    // until `Role::ALL` lists it.
    let number = |r: Role| match r {
        Role::Admin => 0,
        Role::Moderator => 1,
        Role::Triage => 2,
        Role::Verifier => 3,
    };
    let mut seen: Vec<usize> = Role::ALL.into_iter().map(number).collect();
    seen.sort_unstable();
    assert_eq!(seen, [0, 1, 2, 3], "Role::ALL lists every variant once");
    for r in Role::ALL {
        assert_eq!(Role::from_token(r.token()), Some(r));
        assert_eq!(Role::parse(r.as_str()), Some(r));
    }
    let covered = |by: Role| Role::ALL.into_iter().filter(move |t| by.covers(*t));
    assert_eq!(covered(Role::Admin).count(), 4);
    assert_eq!(
        covered(Role::Moderator).collect::<Vec<_>>(),
        [Role::Moderator, Role::Triage]
    );
    assert_eq!(covered(Role::Triage).collect::<Vec<_>>(), [Role::Triage]);
    assert_eq!(covered(Role::Verifier).count(), 0);
    // The derived order ranks the verifier below triage, so a member with
    // both shows triage.
    assert!(Role::Verifier < Role::Triage);
}

/// `getConfig`'s `viewer.role` is Ozone's three-way answer.
#[test]
fn the_viewer_token_is_admin_moderator_or_triage() {
    assert_eq!(Role::Admin.viewer_token(), TOKEN_ADMIN);
    assert_eq!(Role::Moderator.viewer_token(), TOKEN_MODERATOR);
    assert_eq!(Role::Triage.viewer_token(), TOKEN_TRIAGE);
    assert_eq!(Role::Verifier.viewer_token(), TOKEN_TRIAGE);
}

#[test]
fn the_permission_list_is_fixed_and_cases_view_is_labeler_scope() {
    assert_eq!(Permission::ALL.len(), 39);
    for p in Permission::ALL {
        assert_eq!(Permission::parse(p.id()), Some(*p));
        assert!(!p.description().is_empty());
    }
    assert_eq!(Permission::CasesView.scope(), Scope::Labeler);
    assert_eq!(INSTANCE_SCOPE.iter().count(), 6);
    assert!(INSTANCE_SCOPE.iter().all(|p| p.scope() == Scope::Instance));
    assert_eq!(
        Perms::from_ids(["cases.view", "later.thing"]).ids(),
        ["cases.view"]
    );
    // An example custom "admin": every permission but five,
    // `horizon.reveal` and the openings log's two.
    let example = OWNER_PERMS.minus(Perms::of(&[
        Permission::InstanceLabelers,
        Permission::InstanceRoles,
        Permission::LabelerSetup,
        Permission::LabelerDefinitions,
        Permission::LabelerPublish,
        Permission::HorizonReveal,
        Permission::OpeningsView,
        Permission::OpeningsManage,
    ]));
    assert!(example.within(ADMIN_PERMS));
}

/// `horizon.reveal` is per labeler, held by `owner` alone among
/// the built-ins, and gates nothing in cairn.
#[test]
fn horizon_reveal_is_the_owners_alone_by_default() {
    let p = Permission::HorizonReveal;
    assert_eq!(p.id(), "horizon.reveal");
    assert_eq!(p.scope(), Scope::Labeler);
    assert!(OWNER_PERMS.has(p));
    assert!(Grants::owner().has(p));
    for r in ROLES {
        assert!(!built_in_perms(r).has(p), "{r}");
    }
    assert!(CALL_SITES.iter().all(|c| c.permission != p));
}

/// The openings log's two permissions come from the instance role alone, and
/// `owner` alone holds them among the built-ins.
#[test]
fn the_openings_log_is_the_owners_alone_by_default() {
    for (p, id) in [
        (Permission::OpeningsView, "openings.view"),
        (Permission::OpeningsManage, "openings.manage"),
    ] {
        assert_eq!(p.id(), id);
        assert_eq!(p.scope(), Scope::Instance);
        assert!(OWNER_PERMS.has(p));
        assert!(!OWNER_PERMS.labeler_scope().has(p), "{id}");
        for r in Role::ALL {
            assert!(!built_in_perms(r).has(p), "{r}: {id}");
        }
        assert!(CALL_SITES.iter().any(|c| c.permission == p), "{id}");
    }
}

/// `horizon.umbrae_posts` is per labeler, held by every built-in but
/// `verifier` and ticked for a new role, and gates nothing in cairn.
#[test]
fn horizon_umbrae_posts_is_every_moderation_roles_by_default() {
    let p = Permission::HorizonUmbraePosts;
    assert_eq!(p.id(), "horizon.umbrae_posts");
    assert_eq!(p.scope(), Scope::Labeler);
    assert!(OWNER_PERMS.has(p));
    for r in ROLES {
        assert!(built_in_perms(r).has(p), "{r}");
    }
    assert!(!built_in_perms(Role::Verifier).has(p));
    assert!(NEW_ROLE_PERMS.has(p));
    assert!(CALL_SITES.iter().all(|c| c.permission != p));
    // The lexicon lists every permission, this one included.
    let defs: serde_json::Value =
        serde_json::from_str(include_str!("../../../lexicons/tools/cairn/team/defs.json")).unwrap();
    let known: Vec<&str> = defs["defs"]["permission"]["knownValues"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    let ids: Vec<&str> = Permission::ALL.iter().map(|p| p.id()).collect();
    assert_eq!(known, ids);
}

#[test]
fn a_member_without_the_permission_is_told_which() {
    let e = require(Some(Role::Triage.into()), Permission::Takedowns).unwrap_err();
    assert_eq!(e.status().as_u16(), 401);
    assert_eq!(e.body().error, "AuthenticationRequired");
    assert!(
        e.body()
            .message
            .as_deref()
            .unwrap_or_default()
            .contains("`takedowns`")
    );
    let e = require(None, Permission::CasesView).unwrap_err();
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
fn feed_generator_takedowns_need_takedowns_feedgen() {
    let m = Some(Grants::from(Role::Moderator));
    assert_eq!(status(authorize_takedown(m, &post())), 200);
    assert_eq!(status(authorize_takedown(m, &feedgen())), 401);
    assert_eq!(
        status(authorize_takedown(Some(Role::Admin.into()), &feedgen())),
        200
    );
    assert_eq!(
        status(authorize_takedown(Some(Role::Triage.into()), &post())),
        401
    );
    let account = Subject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    assert_eq!(status(authorize_takedown(m, &account)), 200);
    // A custom role with takedowns.feedgen but not takedowns: neither.
    let only_feedgen = Grants {
        perms: Perms::of(&[Permission::CasesView, Permission::TakedownsFeedgen]),
        token: Role::Admin,
    };
    assert_eq!(
        status(authorize_takedown(Some(only_feedgen), &feedgen())),
        401
    );
}

/// A divert needs `divert` and then what its takedown needs, so a
/// moderator may not divert a feed generator's blobs; `chat.context` alone
/// opens `getMessageContext`'s window, capped at five.
#[test]
fn a_divert_needs_its_takedown_and_the_context_window_its_permission() {
    let m = Some(Grants::from(Role::Moderator));
    let a = Some(Grants::from(Role::Admin));
    assert_eq!(status(authorize_divert(m, &post())), 200);
    assert_eq!(status(authorize_divert(m, &feedgen())), 401);
    assert_eq!(status(authorize_divert(a, &feedgen())), 200);
    for r in [Role::Triage, Role::Verifier] {
        assert_eq!(
            status(authorize_divert(Some(r.into()), &post())),
            401,
            "{r}"
        );
    }
    // `divert` without `takedowns`, and `takedowns` without `divert`.
    let only_divert = Grants {
        perms: Perms::of(&[Permission::CasesView, Permission::Divert]),
        token: Role::Moderator,
    };
    assert_eq!(status(authorize_divert(Some(only_divert), &post())), 401);
    let only_takedowns = Grants {
        perms: Perms::of(&[Permission::CasesView, Permission::Takedowns]),
        token: Role::Moderator,
    };
    assert_eq!(status(authorize_divert(Some(only_takedowns), &post())), 401);
    assert_eq!(status(authorize_divert(None, &post())), 401);

    assert_eq!(message_context_window(Role::Moderator.into(), 3), 3);
    assert_eq!(message_context_window(Role::Admin.into(), 50), 5);
    assert_eq!(message_context_window(Grants::owner(), 50), 5);
    assert_eq!(message_context_window(Role::Triage.into(), 3), 0);
    assert_eq!(message_context_window(Role::Verifier.into(), 3), 0);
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
fn system_labels_need_labels_system_and_feedgen_on_a_feed_generator() {
    let m = Some(Grants::from(Role::Moderator));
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
            Some(Role::Admin.into()),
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
    // Permission first: triage is refused whatever the value.
    assert_eq!(
        status(authorize_label_event(
            Some(Role::Triage.into()),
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
    // A role with labels.apply but not labels.system.
    let plain = Grants {
        perms: Perms::of(&[Permission::CasesView, Permission::LabelsApply]),
        token: Role::Moderator,
    };
    assert_eq!(
        status(authorize_label_event(Some(plain), &post(), ["spam"], [])),
        200
    );
    assert_eq!(
        status(authorize_label_event(Some(plain), &post(), ["!hide"], [])),
        401
    );
}

async fn role_id(pool: &sqlx::PgPool, built_in: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM role WHERE built_in = $1")
        .bind(built_in)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn labels_only(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by)
         VALUES ('tags', 'Tags', 'labels_only', 'active', clock_timestamp(), 'operator') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[crate::testing::cairn_test]
async fn member_lookup_and_add(pool: sqlx::PgPool) {
    assert_eq!(
        lookup(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap(),
        None
    );
    add_member(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await
        .unwrap();
    assert_eq!(
        lookup(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap(),
        Some(Role::Triage.into())
    );
    add_member(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await
        .unwrap();
    assert_eq!(
        lookup(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap(),
        Some(Role::Moderator.into())
    );
    sqlx::query("UPDATE member SET disabled = true WHERE did = 'did:plc:mzaaaaaaaaaaaaaaaaaaaaaa'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        lookup(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap(),
        None,
        "disabled"
    );
    assert!(
        !can_sign_in(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
    );
    add_member(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await
        .unwrap();
    // A labeler role alone carries no instance-scope permission.
    let g = lookup(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(g.perms, ADMIN_PERMS.labeler_scope(), "add re-enables");
    assert!(!g.has(Permission::InstanceMembers));
    let (rows, role): (i64, Option<String>) =
        sqlx::query_as("SELECT count(*), max(role) FROM member")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((rows, role), (1, None), "member.role is no longer written");
}

/// The union of the instance role and the role on L; L's flag
/// stops both on L; the roster-wide flag stops everything.
#[crate::testing::cairn_test]
async fn effective_permissions_are_the_union_and_flags_stop_them(pool: sqlx::PgPool) {
    let tags = labels_only(&pool).await;
    add_member(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await
        .unwrap();
    let admin = role_id(&pool, "admin").await;
    sqlx::query(
        "UPDATE member SET instance_role_id = $1 WHERE did = 'did:plc:mzaaaaaaaaaaaaaaaaaaaaaa'",
    )
    .bind(admin)
    .execute(&pool)
    .await
    .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    let g = grants_on(&mut conn, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", PRIMARY)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(g, Grants::from(Role::Admin));
    // The instance role is effective on every labeler.
    let g = grants_on(&mut conn, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", tags)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(g, Grants::from(Role::Admin));
    // L's flag: nothing on L, the instance role included; still elsewhere.
    sqlx::query("UPDATE member_role SET disabled = true WHERE member_did = 'did:plc:mzaaaaaaaaaaaaaaaaaaaaaa'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        grants_on(&mut conn, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", PRIMARY)
            .await
            .unwrap(),
        None
    );
    assert!(
        grants_on(&mut conn, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", tags)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        can_sign_in(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
    );
    assert!(
        instance_grants(&mut conn, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
            .is_some()
    );
    // The roster-wide flag: nothing anywhere, no sign-in, no instance role.
    sqlx::query("UPDATE member SET disabled = true WHERE did = 'did:plc:mzaaaaaaaaaaaaaaaaaaaaaa'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        grants_on(&mut conn, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", tags)
            .await
            .unwrap(),
        None
    );
    assert!(
        !can_sign_in(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
    );
    assert_eq!(
        instance_grants(&mut conn, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap(),
        None
    );
}

/// A member whose only role is on a labels-only labeler may sign in
/// but is not on the moderation team, and is no member on the primary.
#[crate::testing::cairn_test]
async fn a_labels_only_role_is_not_the_moderation_team(pool: sqlx::PgPool) {
    let tags = labels_only(&pool).await;
    let triage = role_id(&pool, "triage").await;
    sqlx::query(
        "INSERT INTO member (did, disabled, created_at, updated_at) VALUES ('did:plc:tzaaaaaaaaaaaaaaaaaaaaaa', false, clock_timestamp(), clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, granted_by, granted_at)
         VALUES ('did:plc:tzaaaaaaaaaaaaaaaaaaaaaa', $1, $2, 'operator', clock_timestamp())",
    )
    .bind(tags)
    .bind(triage)
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        can_sign_in(&pool, "did:plc:tzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
    );
    assert!(
        !on_moderation_team(&pool, "did:plc:tzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
    );
    assert_eq!(
        lookup(&pool, "did:plc:tzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap(),
        None
    );
    let e = admit(
        &pool,
        "did:plc:tzaaaaaaaaaaaaaaaaaaaaaa",
        "tools.ozone.moderation.getRecord",
    )
    .await
    .unwrap_err();
    assert_eq!(e.status().as_u16(), 401);
    // Admission is per origin's labeler: a member there, not on the primary.
    assert_eq!(
        admit_on(
            &pool,
            "did:plc:tzaaaaaaaaaaaaaaaaaaaaaa",
            "tools.ozone.moderation.getRecord",
            tags
        )
        .await
        .unwrap(),
        Some(Role::Triage.into())
    );
    add_member(&pool, "did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await
        .unwrap();
    assert!(
        on_moderation_team(&pool, "did:plc:tzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
    );
}

#[crate::testing::cairn_test]
async fn admit_lets_non_members_report_only(pool: sqlx::PgPool) {
    add_member(&pool, "did:plc:modzaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await
        .unwrap();
    assert_eq!(
        admit(
            &pool,
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            "tools.ozone.moderation.emitEvent"
        )
        .await
        .unwrap(),
        Some(Role::Moderator.into())
    );
    assert_eq!(
        admit(
            &pool,
            "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa",
            "com.atproto.moderation.createReport"
        )
        .await
        .unwrap(),
        None
    );
    let e = admit(
        &pool,
        "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa",
        "tools.ozone.moderation.emitEvent",
    )
    .await
    .unwrap_err();
    assert_eq!(e.status().as_u16(), 401);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM member")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1, "a refusal writes nothing");
}
