//! Stats groups (; , 354-400,
//! 946-952`).
//!
//! A group is `(queueId, moderatorDid, reportTypes)`, each null when not
//! that dimension. Its `group_key` is Ozone's `groupKey` string:
//! `<queueId|null>|<moderatorDid|null>|<JSON.stringify(reportTypes)|null>`,
//! the array in its stored order, as JSON with no spaces (gap, recorded on
//! #221: serde_json's compact form, which escapes as `JSON.stringify` does
//! for every string Rust can hold).

use sqlx::PgPool;

/// The token prefix of  reasons.
const COM: &str = "com.atproto.moderation.defs#";
/// The token prefix of Ozone's extended reasons.
const OZONE: &str = "tools.ozone.report.defs#";

/// Ozone's nine report-type groups (`REPORT_TYPE_GROUPS`), in Ozone's order,
/// each with its tokens in Ozone's order. The stock UI sends these arrays
/// back verbatim as `reportTypes`.
pub const REPORT_TYPE_GROUPS: [(&str, &[&str]); 9] = [
    (
        "Legacy",
        &[
            "reasonSpam",
            "reasonViolation",
            "reasonMisleading",
            "reasonSexual",
            "reasonRude",
            "reasonOther",
            "reasonAppeal",
        ],
    ),
    ("Appeal", &["reasonAppeal"]),
    (
        "Violence",
        &[
            "reasonViolenceAnimalWelfare",
            "reasonViolenceThreats",
            "reasonViolenceGraphicContent",
            "reasonViolenceSelfHarm",
            "reasonViolenceGlorification",
            "reasonViolenceExtremistContent",
            "reasonViolenceTrafficking",
            "reasonViolenceOther",
        ],
    ),
    (
        "Sexual",
        &[
            "reasonSexualAbuseContent",
            "reasonSexualNCII",
            "reasonSexualSextortion",
            "reasonSexualDeepfake",
            "reasonSexualAnimal",
            "reasonSexualUnlabeled",
            "reasonSexualOther",
        ],
    ),
    (
        "Child Safety",
        &[
            "reasonChildSafetyCSAM",
            "reasonChildSafetyGroom",
            "reasonChildSafetyMinorPrivacy",
            "reasonChildSafetyEndangerment",
            "reasonChildSafetyHarassment",
            "reasonChildSafetyPromotion",
            "reasonChildSafetyOther",
        ],
    ),
    (
        "Harassment",
        &[
            "reasonHarassmentTroll",
            "reasonHarassmentTargeted",
            "reasonHarassmentHateSpeech",
            "reasonHarassmentDoxxing",
            "reasonHarassmentOther",
        ],
    ),
    (
        "Misleading",
        &[
            "reasonMisleadingBot",
            "reasonMisleadingImpersonation",
            "reasonMisleadingSpam",
            "reasonMisleadingScam",
            "reasonMisleadingSyntheticContent",
            "reasonMisleadingMisinformation",
            "reasonMisleadingOther",
        ],
    ),
    (
        "Rule Violations",
        &[
            "reasonRuleSiteSecurity",
            "reasonRuleStolenContent",
            "reasonRuleProhibitedSales",
            "reasonRuleBanEvasion",
            "reasonRuleOther",
        ],
    ),
    (
        "Civic",
        &[
            "reasonCivicElectoralProcess",
            "reasonCivicDisclosure",
            "reasonCivicInterference",
            "reasonCivicMisinformation",
            "reasonCivicImpersonation",
        ],
    ),
];

/// The full tokens of a report-type group: the Legacy group is 
/// `com.atproto.moderation.defs#` reasons, every other group Ozone's
/// `tools.ozone.report.defs#` ones.
pub fn group_tokens(name: &str, short: &[&str]) -> Vec<String> {
    let prefix = if name == "Legacy" { COM } else { OZONE };
    short.iter().map(|s| format!("{prefix}{s}")).collect()
}

/// One stats group.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Group {
    /// A queue id, `-1` for the unqueued reports, or none.
    pub queue_id: Option<i32>,
    /// A moderator's DID, or none.
    pub moderator_did: Option<String>,
    /// A report-type group's tokens, in order, or none.
    pub report_types: Option<Vec<String>>,
}

impl Group {
    /// The aggregate group.
    pub fn aggregate() -> Self {
        Self {
            queue_id: None,
            moderator_did: None,
            report_types: None,
        }
    }

    /// Ozone's `groupKey`.
    pub fn key(&self) -> String {
        let queue = self
            .queue_id
            .map_or_else(|| "null".to_owned(), |q| q.to_string());
        let moderator = self.moderator_did.as_deref().unwrap_or("null");
        let types = self.report_types.as_ref().map_or_else(
            || "null".to_owned(),
            |t| serde_json::to_string(t).expect("strings serialize"),
        );
        format!("{queue}|{moderator}|{types}")
    }

    /// The group a request selects (): `queueId ??
    /// null`, `moderatorDid ?? null`, `reportTypes` when non-empty. A
    /// combination that is not an enumerated group selects no row.
    pub fn of_request(
        queue_id: Option<i32>,
        moderator_did: Option<&str>,
        report_types: &[String],
    ) -> Self {
        Self {
            queue_id,
            moderator_did: moderator_did.map(str::to_owned),
            report_types: (!report_types.is_empty()).then(|| report_types.to_vec()),
        }
    }
}

/// The nine report-type groups, in Ozone's order.
pub fn report_type_groups() -> Vec<Group> {
    REPORT_TYPE_GROUPS
        .iter()
        .map(|(name, short)| Group {
            queue_id: None,
            moderator_did: None,
            report_types: Some(group_tokens(name, short)),
        })
        .collect()
}

/// Every group a computation of labeler `labeler_id` writes, in Ozone's
/// order (`enumerateGroups`): the aggregate; each of its queues that is
/// enabled and not deleted, strict queues included;
/// the unqueued reports (`-1`); each active member (not disabled) whose role
/// is admin, moderator or triage (by DID; the instance roster until roles
/// are per labeler); the nine report-type groups.
///
/// # Errors
///
/// A database error.
pub async fn enumerate_groups(pool: &PgPool, labeler_id: i64) -> Result<Vec<Group>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    enumerate_groups_on(&mut conn, labeler_id).await
}

/// [`enumerate_groups`] on one connection (a computation's snapshot).
///
/// # Errors
///
/// A database error.
pub async fn enumerate_groups_on(
    conn: &mut sqlx::PgConnection,
    labeler_id: i64,
) -> Result<Vec<Group>, sqlx::Error> {
    let queues: Vec<i32> = sqlx::query_scalar(
        "SELECT id FROM report_queue
         WHERE enabled AND deleted_at IS NULL AND labeler_id = $1 ORDER BY id",
    )
    .bind(labeler_id)
    .fetch_all(&mut *conn)
    .await?;
    let members: Vec<String> = sqlx::query_scalar(
        // Every member with an effective assignment on the primary
        //.
        "SELECT did FROM member_effective WHERE labeler_id = $1 ORDER BY did",
    )
    .bind(crate::auth::roles::PRIMARY)
    .fetch_all(&mut *conn)
    .await?;
    let mut groups = vec![Group::aggregate()];
    groups.extend(queues.into_iter().map(|id| Group {
        queue_id: Some(id),
        ..Group::aggregate()
    }));
    groups.push(Group {
        queue_id: Some(-1),
        ..Group::aggregate()
    });
    groups.extend(members.into_iter().map(|did| Group {
        moderator_did: Some(did),
        ..Group::aggregate()
    }));
    groups.extend(report_type_groups());
    Ok(groups)
}

#[cfg(test)]
mod tests;
