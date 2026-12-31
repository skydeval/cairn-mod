//! The plan pass and the one data transaction.
//!
//! **The plan pass** runs every mapping over the source snapshot with
//! nothing written, so every refusal surfaces before any write, and counts
//! what the write pass will.
//!
//! **The write pass** runs in one transaction on the target, the chain-tip
//! lock taken first: the run row; labeler 1's identities, keys,
//! definitions and reasons; the team; settings, sets, templates, safelink;
//! queues; events with their details; statuses; labels; the outbox; the
//! undefined-values flag; reports, activities, assignments, report
//! statistics; scheduled actions; expiring tags; strikes; inbox;
//! verifications; tracked accounts; the cursors and markers; the
//! sequences; the run row's final columns and its hash; the four audit rows
//! after the history; then the whole chain verified and the counts compared
//! with the plan's. Any failure rolls everything back; the caller commits.

use serde_json::{Value, json};

use super::items::{Final, Tally};
use super::map::{self, Ctx, Out};
use super::refusal::Refusal;
use crate::db::OrderedTx;
use crate::db::audit::{NewConfigChange, append_config_change_at};

use super::run::sendable as S;

/// What both passes produce.
#[derive(Debug, Clone, Default)]
pub struct Passed {
    /// The counts.
    pub tally: Tally,
    /// The team audit row's body.
    pub team: Value,
    /// The service DID's highest label id written.
    pub label_head: i64,
    /// The highest label id of any `src`.
    pub label_max: Option<i64>,
    /// Undefined values in the history, with their label counts.
    pub undefined: Vec<(String, i64)>,
}

/// Every mapping, in the write pass's order.
async fn passes(
    ctx: &mut Ctx<'_>,
    out: &mut Out<'_>,
    team_dids: &[(&'static str, String)],
    defined: &[String],
) -> Result<Passed, Refusal> {
    let team = map::team::run(ctx, out, team_dids).await?;
    map::misc::settings(ctx, out).await?;
    map::misc::sets(ctx, out).await?;
    map::misc::templates(ctx, out).await?;
    map::misc::safelink(ctx, out).await?;
    map::reports::queues(ctx, out).await?;
    map::events::run(ctx, out).await?;
    map::statuses::run(ctx, out).await?;
    let labels = map::labels::run(ctx, out).await?;
    map::outbox::run(ctx, out).await?;
    let undefined = map::finish::undefined_values(ctx, out, defined).await?;
    map::reports::reports(ctx, out).await?;
    map::reports::activities(ctx, out).await?;
    map::reports::assignments(ctx, out).await?;
    map::reports::stats(ctx, out).await?;
    map::misc::scheduled(ctx, out).await?;
    map::finish::scheduled_closures(out).await?;
    map::misc::expiring_tags(ctx, out).await?;
    map::finish::strikes(ctx, out).await?;
    map::misc::inbox(ctx, out).await?;
    map::misc::verifications(ctx, out).await?;
    map::finish::tracked_accounts(out).await?;
    let cursors = map::finish::read_cursors(ctx).await?;
    map::finish::service_state(out, &cursors).await?;
    // The label stream's floor, when Ozone's top id is not a service-DID
    // row that was written.
    if let (Some(conn), Some(max)) = (out.conn()?, labels.max)
        && labels.service_max.unwrap_or(0) < max
    {
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at)
             VALUES ('label_seq_floor', jsonb_build_object($1::text, $2::bigint), clock_timestamp())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
        )
        .bind(&ctx.service_did)
        .bind(max)
        .execute(conn)
        .await
        .map_err(|e| Refusal::target(&e))?;
    }
    map::finish::setvals(out).await?;
    Ok(Passed {
        tally: out.tally.clone(),
        team,
        label_head: labels.service_max.unwrap_or(0).max(labels.max.unwrap_or(0)),
        label_max: labels.max,
        undefined,
    })
}

/// The plan pass.
///
/// # Errors
///
/// Every refusal of the mappings.
pub async fn plan(
    ctx: &mut Ctx<'_>,
    team_dids: &[(&'static str, String)],
    defined: &[String],
) -> Result<Passed, Refusal> {
    let mut out = Out::plan();
    passes(ctx, &mut out, team_dids, defined).await
}

/// What the run row records beyond the passes.
#[derive(Debug, Clone)]
pub struct RunFacts {
    /// The newest applied migration.
    pub source_version: String,
    /// The schema.
    pub source_schema: String,
    /// `S`.
    pub snapshot_at: chrono::DateTime<chrono::Utc>,
    /// The fixed list of flags.
    pub options: Value,
    /// The report's other contents.
    pub summary: Value,
    /// The source label sequence's last value.
    pub label_seq_last: Option<i64>,
    /// The owner's DID.
    pub owner: String,
}

/// What the write pass did.
#[derive(Debug, Clone)]
pub struct Written {
    /// The run row.
    pub run_id: i64,
    /// Its hash.
    pub report_sha256: [u8; 32],
    /// The passes' result.
    pub passed: Passed,
}

/// The write pass, inside `tx`, which holds the chain-tip lock; the
/// identities are written by `identities` (labeler 1's import, which
/// returns the `imported` audit body). The caller commits.
///
/// # Errors
///
/// Every refusal of the mappings, a chain that does not verify, or a count
/// that differs from the plan's: nothing is committed.
#[allow(clippy::too_many_arguments)]
pub async fn write(
    tx: &mut OrderedTx,
    ctx: &mut Ctx<'_>,
    facts: &RunFacts,
    sources: &crate::model::labeler::import::Sources<'_>,
    team_dids: &[(&'static str, String)],
    defined: &[String],
    planned: &Passed,
) -> Result<Written, Refusal> {
    let t = |e: sqlx::Error| Refusal::target(&e);
    let o = |e: crate::db::LockOrderError| Refusal::SelfCheck(e.to_string());
    let conn = tx.after_chain_tip().map_err(o)?;
    let run_id = super::items::insert_run(
        conn,
        &facts.source_version,
        &facts.source_schema,
        facts.snapshot_at,
        &facts.options,
    )
    .await
    .map_err(t)?;
    let imported = S(crate::model::labeler::import::import_in(
        conn,
        sources,
        facts.snapshot_at,
    ))
    .await
    .map_err(t)?;
    // The public identity's keys, by `did:key`, for the label re-sign's
    // history.
    let keys: Vec<(i64, String)> = sqlx::query_as(
        "SELECT k.id, k.public_key FROM labeler_key k
         JOIN labeler_identity i ON i.id = k.identity_id
         WHERE i.labeler_id = 1 AND i.side = 'public'",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(t)?;
    let current = ctx.key.did_key();
    ctx.current_key_id = keys.iter().find(|(_, k)| *k == current).map(|(id, _)| *id);
    for (k, id) in &mut ctx.older_keys {
        *id = keys.iter().find(|(_, p)| *p == *k).map(|(i, _)| *i);
    }
    // Every imported event is hashed canonically: the cutoff is written
    // before the first event, on the empty target.
    let cutoff = crate::db::audit::ensure_canonical_from(conn)
        .await
        .map_err(t)?;
    let tip = crate::db::audit::chain_tip(conn, crate::model::labeler::PRIMARY)
        .await
        .map_err(t)?;
    let passed = {
        let mut out = Out::write(tx, run_id, tip, cutoff);
        S(passes(ctx, &mut out, team_dids, defined)).await?
    };
    // The run row's final columns and its hash.
    let now = tx.db_now().await.map_err(t)?;
    let conn = tx.after_chain_tip().map_err(o)?;
    let outbox_id_max: Option<i64> = sqlx::query_scalar("SELECT max(id) FROM enforcement_outbox")
        .fetch_one(&mut *conn)
        .await
        .map_err(t)?;
    let label_head: Option<i64> = sqlx::query_scalar("SELECT max(seq) FROM label WHERE src = $1")
        .bind(&ctx.service_did)
        .fetch_one(&mut *conn)
        .await
        .map_err(t)?;
    let fin = Final {
        finished_at: now,
        counts: passed.tally.counts_json(),
        summary: facts.summary.clone(),
        label_head: label_head.unwrap_or(0),
        label_seq_last: facts.label_seq_last,
        outbox_id_max,
    };
    let hash = S(super::items::finish_run(conn, run_id, &fin))
        .await
        .map_err(t)?;
    // The four audit rows after the history.
    let mut members_body = imported.body.clone();
    members_body["members"] = Value::Null;
    let rows = [
        NewConfigChange {
            labeler_id: Some(crate::model::labeler::PRIMARY),
            actor: "operator".into(),
            kind: "ozone_imported".into(),
            body: json!({
                "source_version": facts.source_version,
                "snapshot_at": super::items::hash_time(facts.snapshot_at),
                "counts": fin.counts,
                "report_sha256": hex::encode(hash),
                "import_run_id": run_id,
            }),
        },
        NewConfigChange {
            labeler_id: Some(crate::model::labeler::PRIMARY),
            actor: "operator".into(),
            kind: "ozone_team_imported".into(),
            body: passed.team.clone(),
        },
        NewConfigChange {
            labeler_id: Some(crate::model::labeler::PRIMARY),
            actor: "operator".into(),
            kind: "imported".into(),
            body: members_body,
        },
    ];
    for c in &rows {
        let mut held = tx.chain_tip_conn().map_err(o)?;
        append_config_change_at(&mut held, c, now)
            .await
            .map_err(t)?;
    }
    {
        let mut held = tx.chain_tip_conn().map_err(o)?;
        S(crate::model::team::name_owner_in(
            &mut held,
            &facts.owner,
            now,
        ))
        .await
        .map_err(|e| Refusal::SelfCheck(format!("naming the owner: {e:?}")))?;
    }
    // The whole chain, verified inside the transaction.
    let conn = tx.after_chain_tip().map_err(o)?;
    let report = S(crate::db::audit::verify_in(conn)).await.map_err(t)?;
    if !report.is_clean() {
        return Err(Refusal::SelfCheck(format!(
            "the audit chain does not verify: {} broken link(s), the first {:?}",
            report.broken.len(),
            report.broken.first()
        )));
    }
    // The counts against the plan's.
    if let Some(d) = passed
        .tally
        .difference(&planned.tally, &[map::finish::STRIKE_DIFF])
    {
        return Err(Refusal::SelfCheck(d));
    }
    Ok(Written {
        run_id,
        report_sha256: hash,
        passed,
    })
}
