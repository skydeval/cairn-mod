//! The blob divert (`modEventDivert`): [`Intake::emit_divert`].
//!
//! A divert sends a record's blobs to the divert service and then takes
//! the record down. The uploads cannot be undone, so every check cairn
//! would refuse the divert or its follow-up takedown with runs first:
//!
//! 1. **Checks before anything is sent**: `[blob_divert]` configured, a
//!    record subject, one the caller may read (`403 NotRevealable` for a
//!    kryphocron post no report opened, [`crate::model::opened`]: its media
//!    would go to an outside service), then the follow-up takedown's whole prelude (the
//!    labeler route, the label hold and signer, scope on the takedown's
//!    punitive path, the lock-free prechecks of both events, the protected
//!    tags), but not the "already taken down" check: a taken-down record
//!    may be diverted. Then the PDS target and the record's read, once;
//!    the caller's CIDs against what the takedown would cover (the stored
//!    versions and the one just read); last, the author's PDS, resolved
//!    fresh (`500` when it does not resolve). Every refusal here sends
//!    nothing and writes nothing.
//! 2. **The uploads**: the stopping flag, the intent row (kind `divert`,
//!    the service's origin as its host), then every blob in parallel
//!    ([`crate::outside::divert`]), each settled before the answer. A blob
//!    that failed answers `502 UpstreamFailure` and writes no event; the
//!    intent row says what may have been sent (`unrecorded` when some
//!    blobs were, `not_sent` when every blob was definitely refused,
//!    `unknown` otherwise).
//! 3. **The divert event**, committed on its own under the recording
//!    budget, with `meta.divertedCids` and `meta.divertService`, settling
//!    the intent row `recorded`. When its runs are spent, the answer is
//!    `500` "the blobs were sent to the divert service; no event records
//!    it" and `divert_sent_unrecorded` is logged; no takedown follows.
//! 4. **The follow-up takedown**, `[DIVERT_SIDE_EFFECT]`, with the caller's
//!    `reportAction`, through the
//!    takedown path from its prelude on (now with the taken-down check),
//!    with step 1's reads, under a fresh recording budget. A refusal
//!    answers as the takedown would (the divert stays recorded); a
//!    failure of its transaction answers with the divert's event id and
//!    logs `divert_takedown_failed`.
//!
//! The answer is the divert event.

#![deny(clippy::wildcard_enum_match_arm)]

use serde_json::json;

use super::*;
use crate::model::events::DivertMeta;
use crate::model::subject::SubjectKind;
use crate::outside::divert::{BlobEnd, Diverter};

/// The follow-up takedown's comment (Ozone's).
pub const DIVERT_SIDE_EFFECT: &str =
    "[DIVERT_SIDE_EFFECT]: Automatically taking down after divert event";

/// The answer when the blobs went out and no event records it.
pub const DIVERT_SENT_UNRECORDED: &str =
    "the blobs were sent to the divert service; no event records it";

/// `400 InvalidRequest` "BlobDiverter not configured for this service"
/// (Ozone's text): no `[blob_divert]`.
pub fn divert_not_configured() -> XrpcError {
    XrpcError::invalid_request("BlobDiverter not configured for this service")
}

/// The follow-up takedown of divert `ev`: the caller's subject, actor and
/// `modTool` and `reportAction`, the diverted CIDs (checked against the
/// covered set again under the per-URI lock), Ozone's comment.
fn follow_up(ev: &Event) -> Event {
    let mut td = Event::new(EventType::Takedown, ev.subject.clone(), &ev.created_by);
    td.labeler_id = ev.labeler_id;
    td.subject_cid.clone_from(&ev.subject_cid);
    td.blob_cids.clone_from(&ev.blob_cids);
    td.mod_tool.clone_from(&ev.mod_tool);
    td.mod_tool_json.clone_from(&ev.mod_tool_json);
    td.report_action.clone_from(&ev.report_action);
    td.comment = Some(DIVERT_SIDE_EFFECT.to_owned());
    td
}

/// The follow-up takedown an earlier run committed unseen: the record's
/// newest `[DIVERT_SIDE_EFFECT]` takedown by the caller after the divert
/// event `divert_id`, on the follow-up `td`'s event key.
///
/// # Errors
///
/// A database error.
pub(super) async fn landed_takedown(
    conn: &mut sqlx::PgConnection,
    td: &Event,
    divert_id: i64,
) -> Result<Option<i64>, sqlx::Error> {
    let key = td.subject.event_key().pred("");
    key.bind(
        sqlx::query_scalar(&format!(
            "SELECT id FROM moderation_event
             WHERE labeler_id = $1 AND action = 'modEventTakedown' AND id > $2
               AND created_by = $3 AND comment = $4 AND {}
             ORDER BY id DESC LIMIT 1",
            key.render(5)
        ))
        .bind(td.labeler_id)
        .bind(divert_id)
        .bind(&td.created_by)
        .bind(DIVERT_SIDE_EFFECT),
    )
    .fetch_optional(conn)
    .await
}

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver + TargetResolver,
{
    /// A divert (module docs). `diverter` is the outside side; `None` (no
    /// `[blob_divert]`) refuses it.
    ///
    /// # Errors
    ///
    /// Every refusal of the module docs.
    pub async fn emit_divert(
        &self,
        ev: &Event,
        opts: &EmitOptions<'_, I>,
        diverter: Option<&dyn Diverter>,
    ) -> Result<Emitted, XrpcError> {
        let Some(diverter) = diverter.filter(|_| self.config.blob_divert.is_some()) else {
            return Err(divert_not_configured());
        };
        let (true, Some(uri)) = (
            matches!(ev.subject.kind(), SubjectKind::Record(_)),
            record_uri(&ev.subject),
        ) else {
            return Err(XrpcError::invalid_request("Invalid subject type"));
        };
        if !self.open_to_caller(ev).await? {
            return Err(XrpcError::new(
                axum::http::StatusCode::FORBIDDEN,
                "NotRevealable",
                Some(opened::CLOSED_WORDS),
            ));
        }
        let did = ev.subject.did();
        // The takedown closes the reports, so its prelude checks them before
        // the uploads; the divert event itself touches none.
        let mut td = follow_up(ev);
        let ev = &Event {
            report_action: None,
            ..ev.clone()
        };
        check_umbrae(&td, None, self.config.prism.umbrae_posts)?;

        // 1. The follow-up's prelude, without the taken-down check, and the
        // divert event's own prechecks.
        self.prelude(&td, opts, false).await?;
        self.precheck(ev, false).await?;
        let (target, appview, stored) = self.takedown_targets(&td).await?;
        let (reads, pre) = self
            .capture_read(&uri, did, opts.deadline)
            .await
            .map_err(db_error)?;
        self.check_divert_cids(&reads, &ev.blob_cids).await?;
        let Some(pds) = diverter.resolve_pds(did).await else {
            tracing::warn!(event = "divert_pds_unresolved", did);
            return Err(XrpcError::internal());
        };

        // 2. The flag, the intent row, then the uploads.
        opts.outside.stop.refuse()?;
        let origin = diverter.origin();
        let intent_id = intent::insert(
            &self.pool,
            opts.outside.stop.serve_id(),
            &NewIntent {
                kind: Kind::Divert,
                labeler_id: ev.labeler_id,
                subject_did: did,
                subject_uri: Some(&uri),
                host: Some(&origin),
                created_by: &ev.created_by,
            },
        )
        .await
        .map_err(|e| {
            tracing::error!(event = "outside_call_intent_failed", kind = "divert", did,
                            error = %crate::error::Error::from(e));
            XrpcError::unavailable("Unavailable", "nothing was sent; try again")
        })?;
        let blobs = ev.blob_cids.len();
        let results = futures_util::future::join_all(
            ev.blob_cids
                .iter()
                .map(|c| diverter.divert_blob(&pds, did, &uri, c)),
        )
        .await;
        let uploaded = results
            .iter()
            .filter(|r| r.end == BlobEnd::Uploaded)
            .count();
        if uploaded < blobs {
            let outcome = if uploaded > 0 {
                tracing::error!(
                    event = "divert_partial_upload",
                    intent_id,
                    did,
                    uri = %uri,
                    uploaded,
                    blobs,
                );
                Settle::Unrecorded
            } else if results.iter().all(|r| r.end == BlobEnd::Refused) {
                Settle::NotSent
            } else {
                Settle::Unknown
            };
            for r in &results {
                if let Some(last) = r.attempts.last() {
                    tracing::warn!(
                        event = "divert_blob_failed",
                        intent_id,
                        did,
                        attempts = r.attempts.len(),
                        why = %last.why,
                    );
                }
            }
            let detail = json!({"blobs": blobs, "uploaded": uploaded});
            intent::settle(&self.pool, intent_id, &Settlement::of(outcome, detail)).await;
            return Err(XrpcError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "UpstreamFailure",
                Some(format!(
                    "Failed to process blobs ({uploaded} of {blobs} sent)"
                )),
            ));
        }

        // 3. The divert event, on its own.
        let mut dv = ev.clone();
        dv.divert = Some(DivertMeta {
            cids: ev.blob_cids.clone(),
            service: origin.clone(),
        });
        let rec = Recording {
            landed: Landed::Intent(intent_id),
            host: None,
            detail: json!({"blobs": blobs}),
        };
        let dvr = &dv;
        let recorded = self
            .record(&rec, Vec::new(), |mut tx: OrderedTx| async move {
                let r: Result<Wrote, XrpcError> = async {
                    let w = write_event(&mut tx, dvr).await.map_err(event_error)?;
                    Ok(Wrote {
                        event_id: w.event_id,
                        created_at: w.created_at,
                        outbox_changed: false,
                        snapshot: None,
                    })
                }
                .await;
                (tx, r)
            })
            .await;
        let divert = match recorded {
            Ok(w) => w,
            Err(spent) => {
                let detail = json!({
                    "blobs": blobs,
                    "error": spent.error.body().error,
                    "attempts": spent.attempts,
                });
                let s = Settlement::of(Settle::Unrecorded, detail);
                match intent::settle(&self.pool, intent_id, &s).await {
                    // The last run's commit landed unseen: recorded.
                    Settled::Missed {
                        outcome: Some(found),
                        event_id: Some(e),
                    } if found == Settle::Recorded.as_str() => {
                        let mut c = self.pool.acquire().await.map_err(db_error)?;
                        landed_wrote(&mut c, e, false).await?
                    }
                    Settled::Updated | Settled::Missed { .. } | Settled::Failed => {
                        tracing::error!(
                            event = "divert_sent_unrecorded",
                            intent_id,
                            did,
                            uri = %uri,
                            service = %origin,
                            blobs,
                            error = %spent.error.body().error,
                            attempts = spent.attempts,
                        );
                        return Err(outside_error(DIVERT_SENT_UNRECORDED));
                    }
                }
            }
        };

        // 4. The follow-up takedown: its prelude again, now with the
        // taken-down check, then its transaction with step 1's reads.
        td.target_services = stored;
        let (tdr, reads, target_ref, appview) = (&td, &reads, &target, &appview);
        let emitted = |outbox_changed: bool| Emitted {
            event_id: divert.event_id,
            created_at: divert.created_at,
            outbox_changed,
            target: Some(target.clone()),
            snapshot: None,
            email: None,
        };
        self.prelude(tdr, opts, true).await?;
        let feed = self.feed_for(tdr).await?;
        let feed = &feed;
        let rec = Recording {
            landed: Landed::DivertTakedown {
                divert_event_id: divert.event_id,
            },
            host: None,
            detail: serde_json::Value::Null,
        };
        let divert_id = divert.event_id;
        let taken = self
            .record(&rec, vec![pre], |mut tx: OrderedTx| async move {
                let r = self
                    .record_takedown(
                        &mut tx,
                        tdr,
                        reads,
                        target_ref,
                        appview,
                        opts,
                        feed,
                        Some(divert_id),
                    )
                    .await;
                (tx, r)
            })
            .await;
        match taken {
            Ok(w) => Ok(emitted(w.outbox_changed)),
            Err(spent) if spent.error.status().is_client_error() => Err(spent.error),
            Err(spent) => {
                // A last run that committed unseen is not a failure.
                if let Ok(mut c) = self.pool.acquire().await
                    && let Ok(Some(_)) = landed_takedown(&mut c, tdr, divert_id).await
                {
                    return Ok(emitted(true));
                }
                tracing::error!(
                    event = "divert_takedown_failed",
                    did,
                    uri = %uri,
                    divert_event_id = divert_id,
                    error = %spent.error.body().error,
                );
                Err(XrpcError::new(
                    spent.error.status(),
                    spent.error.body().error.clone(),
                    Some(format!(
                        "the divert was recorded as event {divert_id}; the takedown failed: take the record down separately"
                    )),
                ))
            }
        }
    }

    /// The follow-up's caller-CID check before any upload: against the
    /// covered set of the stored versions and the version just read, in a
    /// transaction that applies the read and is then rolled back.
    async fn check_divert_cids(&self, reads: &Reads, cids: &[String]) -> Result<(), XrpcError> {
        let mut tx = self.begin().await?;
        let r: Result<(), XrpcError> = async {
            tx.lock_uri(&reads.uri).await.map_err(tx_error)?;
            apply_capture(
                tx.conn(),
                reads,
                &self.config.snapshot.public_sources,
                &*self.own,
            )
            .await
            .map_err(db_error)?;
            let covered = rows::covered_set(tx.conn(), &reads.uri)
                .await
                .map_err(db_error)?;
            rows::check_caller_cids(cids, &covered)
        }
        .await;
        let _ = tx.rollback().await;
        r
    }
}
