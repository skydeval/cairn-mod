use sqlx::PgPool;

use super::*;

/// The nine keys, written out as Ozone's `groupKey` produces them.
const OZONE_KEYS: [&str; 9] = [
    r#"null|null|["com.atproto.moderation.defs#reasonSpam","com.atproto.moderation.defs#reasonViolation","com.atproto.moderation.defs#reasonMisleading","com.atproto.moderation.defs#reasonSexual","com.atproto.moderation.defs#reasonRude","com.atproto.moderation.defs#reasonOther","com.atproto.moderation.defs#reasonAppeal"]"#,
    r#"null|null|["tools.ozone.report.defs#reasonAppeal"]"#,
    r#"null|null|["tools.ozone.report.defs#reasonViolenceAnimalWelfare","tools.ozone.report.defs#reasonViolenceThreats","tools.ozone.report.defs#reasonViolenceGraphicContent","tools.ozone.report.defs#reasonViolenceSelfHarm","tools.ozone.report.defs#reasonViolenceGlorification","tools.ozone.report.defs#reasonViolenceExtremistContent","tools.ozone.report.defs#reasonViolenceTrafficking","tools.ozone.report.defs#reasonViolenceOther"]"#,
    r#"null|null|["tools.ozone.report.defs#reasonSexualAbuseContent","tools.ozone.report.defs#reasonSexualNCII","tools.ozone.report.defs#reasonSexualSextortion","tools.ozone.report.defs#reasonSexualDeepfake","tools.ozone.report.defs#reasonSexualAnimal","tools.ozone.report.defs#reasonSexualUnlabeled","tools.ozone.report.defs#reasonSexualOther"]"#,
    r#"null|null|["tools.ozone.report.defs#reasonChildSafetyCSAM","tools.ozone.report.defs#reasonChildSafetyGroom","tools.ozone.report.defs#reasonChildSafetyMinorPrivacy","tools.ozone.report.defs#reasonChildSafetyEndangerment","tools.ozone.report.defs#reasonChildSafetyHarassment","tools.ozone.report.defs#reasonChildSafetyPromotion","tools.ozone.report.defs#reasonChildSafetyOther"]"#,
    r#"null|null|["tools.ozone.report.defs#reasonHarassmentTroll","tools.ozone.report.defs#reasonHarassmentTargeted","tools.ozone.report.defs#reasonHarassmentHateSpeech","tools.ozone.report.defs#reasonHarassmentDoxxing","tools.ozone.report.defs#reasonHarassmentOther"]"#,
    r#"null|null|["tools.ozone.report.defs#reasonMisleadingBot","tools.ozone.report.defs#reasonMisleadingImpersonation","tools.ozone.report.defs#reasonMisleadingSpam","tools.ozone.report.defs#reasonMisleadingScam","tools.ozone.report.defs#reasonMisleadingSyntheticContent","tools.ozone.report.defs#reasonMisleadingMisinformation","tools.ozone.report.defs#reasonMisleadingOther"]"#,
    r#"null|null|["tools.ozone.report.defs#reasonRuleSiteSecurity","tools.ozone.report.defs#reasonRuleStolenContent","tools.ozone.report.defs#reasonRuleProhibitedSales","tools.ozone.report.defs#reasonRuleBanEvasion","tools.ozone.report.defs#reasonRuleOther"]"#,
    r#"null|null|["tools.ozone.report.defs#reasonCivicElectoralProcess","tools.ozone.report.defs#reasonCivicDisclosure","tools.ozone.report.defs#reasonCivicInterference","tools.ozone.report.defs#reasonCivicMisinformation","tools.ozone.report.defs#reasonCivicImpersonation"]"#,
];

#[test]
fn the_nine_keys_are_ozones() {
    let keys: Vec<String> = report_type_groups().iter().map(Group::key).collect();
    assert_eq!(keys, OZONE_KEYS);
    let names: Vec<&str> = REPORT_TYPE_GROUPS.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names,
        [
            "Legacy",
            "Appeal",
            "Violence",
            "Sexual",
            "Child Safety",
            "Harassment",
            "Misleading",
            "Rule Violations",
            "Civic"
        ]
    );
}

#[test]
fn other_keys() {
    assert_eq!(Group::aggregate().key(), "null|null|null");
    let q = Group {
        queue_id: Some(3),
        ..Group::aggregate()
    };
    assert_eq!(q.key(), "3|null|null");
    let unqueued = Group {
        queue_id: Some(-1),
        ..Group::aggregate()
    };
    assert_eq!(unqueued.key(), "-1|null|null");
    let m = Group {
        moderator_did: Some("did:plc:modzaaaaaaaaaaaaaaaaaaaa".into()),
        ..Group::aggregate()
    };
    assert_eq!(m.key(), "null|did:plc:modzaaaaaaaaaaaaaaaaaaaa|null");
    // JSON escaping as JSON.stringify.
    let odd = Group {
        report_types: Some(vec!["a\"b\\c\n".into()]),
        ..Group::aggregate()
    };
    assert_eq!(odd.key(), r#"null|null|["a\"b\\c\n"]"#);
}

#[test]
fn a_request_selects_a_group_only_by_its_exact_form() {
    let all: Vec<String> = {
        let mut g = vec![
            Group::aggregate(),
            Group {
                queue_id: Some(3),
                ..Group::aggregate()
            },
            Group {
                moderator_did: Some("did:plc:modzaaaaaaaaaaaaaaaaaaaa".into()),
                ..Group::aggregate()
            },
        ];
        g.extend(report_type_groups());
        g.iter().map(Group::key).collect()
    };
    let is_group = |g: Group| all.contains(&g.key());
    assert!(is_group(Group::of_request(None, None, &[])));
    assert!(is_group(Group::of_request(Some(3), None, &[])));
    assert!(is_group(Group::of_request(
        None,
        Some("did:plc:modzaaaaaaaaaaaaaaaaaaaa"),
        &[]
    )));
    let appeal = vec!["tools.ozone.report.defs#reasonAppeal".to_owned()];
    assert!(is_group(Group::of_request(None, None, &appeal)));
    // A reordered or unlisted array, or queue and moderator together.
    let mut legacy = report_type_groups()[0].report_types.clone().unwrap();
    assert!(is_group(Group::of_request(None, None, &legacy)));
    legacy.reverse();
    assert!(!is_group(Group::of_request(None, None, &legacy)));
    let unlisted = vec!["com.atproto.moderation.defs#reasonSpam".to_owned()];
    assert!(!is_group(Group::of_request(None, None, &unlisted)));
    assert!(!is_group(Group::of_request(
        Some(3),
        Some("did:plc:modzaaaaaaaaaaaaaaaaaaaa"),
        &[]
    )));
}

#[crate::testing::cairn_test]
async fn enumeration_skips_disabled_and_deleted_queues_and_non_members(pool: PgPool) {
    let queue = |name: &'static str, enabled: bool, deleted: bool, strict: bool| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i32>(
                "INSERT INTO report_queue (name, subject_types, report_types, recommended_policies,
                     recommended_labels, created_by, created_at, updated_at, enabled,
                     strict_access, deleted_at)
                 VALUES ($1, '{account}', '{x}', '{}', '{}', 'did:plc:mzaaaaaaaaaaaaaaaaaaaaaa', clock_timestamp(),
                         clock_timestamp(), $2, $4, CASE WHEN $3 THEN clock_timestamp() END)
                 RETURNING id",
            )
            .bind(name)
            .bind(enabled)
            .bind(deleted)
            .bind(strict)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let live = queue("live", true, false, false).await;
    let strict = queue("strict", true, false, true).await;
    queue("off", false, false, false).await;
    queue("gone", true, true, false).await;
    for (did, role, disabled) in [
        ("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa-mod", "moderator", false),
        ("did:plc:azaaaaaaaaaaaaaaaaaaaaaa-admin", "admin", false),
        ("did:plc:czaaaaaaaaaaaaaaaaaaaaaa-triage", "triage", false),
        ("did:plc:dzaaaaaaaaaaaaaaaaaaaaaa-off", "moderator", true),
    ] {
        let role = crate::auth::roles::Role::parse(role).unwrap();
        crate::auth::roles::add_member(&pool, did, role)
            .await
            .unwrap();
        sqlx::query("UPDATE member SET disabled = $2 WHERE did = $1")
            .bind(did)
            .bind(disabled)
            .execute(&pool)
            .await
            .unwrap();
    }
    let keys: Vec<String> = enumerate_groups(&pool, 1)
        .await
        .unwrap()
        .iter()
        .map(Group::key)
        .collect();
    let mut expected = vec![
        "null|null|null".to_owned(),
        format!("{live}|null|null"),
        format!("{strict}|null|null"),
        "-1|null|null".to_owned(),
        "null|did:plc:azaaaaaaaaaaaaaaaaaaaaaa-admin|null".to_owned(),
        "null|did:plc:bzaaaaaaaaaaaaaaaaaaaaaa-mod|null".to_owned(),
        "null|did:plc:czaaaaaaaaaaaaaaaaaaaaaa-triage|null".to_owned(),
    ];
    expected.extend(OZONE_KEYS.iter().map(|k| (*k).to_owned()));
    assert_eq!(keys, expected);
}
