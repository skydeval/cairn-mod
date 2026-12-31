//! The service-layer calls the UI makes that need cairn's source clients
//! (UI handlers call the same service layer as XRPC). The
//! intake and the `emitEvent` route are generic over their clients;
//! [`UiService`] erases them so [`super::UiState`] stays one type, and a
//! test can stand in its own.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use serde_json::Value;
use sqlx::PgConnection;
use tokio::time::Instant;

use crate::auth::roles::Grants;
use crate::clients::appview::{AuthorPage, ThreadItem};
use crate::clients::pds::RecordSource;
use crate::error::XrpcError;
use crate::intake::{AuthorResolver, Intake};
use crate::model::events::Event;
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{Applied, AppviewSource, IndexSource, ReadOutcome};
use crate::model::snapshot::e5::RequestBudget;
use crate::model::subject::Subject;
use crate::outbox::rows::TargetResolver;
use crate::xrpc::appview_reads::{self, Found, List, Order, People};
use crate::xrpc::emit_event::{self, EmitRoute};

/// The subject screen refreshes a subject from its sources at most this
/// often.
pub const REFRESH_EVERY: Duration = Duration::from_secs(300);

/// What the UI asks of the service layer.
pub trait UiService: Send + Sync + 'static {
    /// A completed read of `subject`'s sources, applied as on any path
    /// ([`Intake::refresh`]); whether it completed.
    fn refresh<'a>(&'a self, subject: &'a Subject) -> BoxFuture<'a, Result<bool, XrpcError>>;

    /// Emit `ev` for a signed-in member of `role` exactly as `emitEvent`
    /// does after its JWT and body checks: the role check, the value checks
    /// with the raw `subjectBlobCids`, then [`Intake::emit`] and the pusher
    /// kick ([`emit_event::admit_parsed`], [`emit_event::run_emit`]). The
    /// stored event's id.
    fn emit(
        &self,
        role: Grants,
        ev: Event,
        raw_cids: Vec<String>,
    ) -> BoxFuture<'_, Result<i64, XrpcError>>;

    /// [`Self::emit`] with the audience a label event's labels are
    /// restricted to (an Umbrae labeler's action panel). A service that does
    /// not override it takes no audience.
    fn emit_to(
        &self,
        role: Grants,
        ev: Event,
        raw_cids: Vec<String>,
        audience: Option<String>,
    ) -> BoxFuture<'_, Result<i64, XrpcError>> {
        match audience {
            None => self.emit(role, ev, raw_cids),
            Some(_) => {
                Box::pin(async { Err(crate::model::labeler::umbrae_gate::audience_not_umbrae()) })
            }
        }
    }

    /// Whether [`Self::emit`] would take `ev` as far as it can be told
    /// before it reads or writes anything: the role check and the value
    /// checks ([`emit_event::admit_parsed`]). A service that emits nothing
    /// takes nothing.
    ///
    /// # Errors
    ///
    /// Every refusal of those checks.
    fn check(&self, _role: Grants, _ev: Event, _raw_cids: Vec<String>) -> Result<(), XrpcError> {
        Err(XrpcError::internal())
    }

    /// The server's stop, for work that outlives its request.
    fn stop(&self) -> crate::outside::Stop {
        crate::outside::Stop::default()
    }

    /// [`Self::emit`] for a `modEventEmail`, with the
    /// send's outcome when it sent (the composer's `busy` is read from it;
    /// not a wire field). A service without a send path cannot email.
    fn emit_email(
        &self,
        _role: Grants,
        _ev: Event,
    ) -> BoxFuture<'_, Result<(i64, Option<crate::communication::send::Outcome>), XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    /// `did`'s handle from an identity resolution (the DID
    /// document's `alsoKnownAs`), for an account cairn stores no identity
    /// for, as `getRepos` falls back to one. The resolver's in-memory cache
    /// only: no row is written. A service without a resolver knows none.
    fn resolve_handle<'a>(&'a self, _did: &'a str) -> BoxFuture<'a, Option<String>> {
        Box::pin(async { None })
    }

    /// A moderator's manual re-read of the record `uri` by `did`
    /// ([`Intake::manual_reread`]): a new E5 re-read episode (as a stopped
    /// re-read starts one), then a completed read like any other. A service
    /// without source clients cannot read.
    fn manual_reread<'a>(
        &'a self,
        _uri: &'a str,
        _did: &'a str,
    ) -> BoxFuture<'a, Result<(), XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    /// A reveal-time fetch's read of the `postPrivate` `uri` by `did`, with
    /// no lock held ([`Intake::reveal_read`]). A service without source
    /// clients cannot fetch.
    fn reveal_read<'a>(
        &'a self,
        _uri: &'a str,
        _did: &'a str,
    ) -> BoxFuture<'a, Result<ReadOutcome, sqlx::Error>> {
        Box::pin(async { Err(sqlx::Error::Protocol("no source clients".into())) })
    }

    /// Apply a reveal-time fetch's read in the reveal's transaction, under
    /// the URI's lock ([`Intake::apply_reveal_fetch`]).
    fn reveal_apply<'a>(
        &'a self,
        _conn: &'a mut PgConnection,
        _uri: &'a str,
        _did: &'a str,
        _outcome: &'a ReadOutcome,
    ) -> BoxFuture<'a, Result<Applied, sqlx::Error>> {
        Box::pin(async { Err(sqlx::Error::Protocol("no source clients".into())) })
    }

    /// The public thread around the post `uri` from the hydration appviews
    /// in order (`[hydration] appview_url`, then `fallback_appview_url`), the
    /// first answer kept; `None` when none answered. Display data only, for
    /// the Thread lens; a service without appviews reads none.
    fn appview_thread<'a>(&'a self, _uri: &'a str) -> BoxFuture<'a, Option<Vec<ThreadItem>>> {
        Box::pin(async { None })
    }

    /// One page of `did`'s public replies from `cursor`, from the hydration
    /// appviews in order as [`Self::appview_thread`]. Display data only.
    fn appview_author_replies<'a>(
        &'a self,
        _did: &'a str,
        _cursor: Option<String>,
    ) -> BoxFuture<'a, Option<AuthorPage>> {
        Box::pin(async { None })
    }

    /// A public post's versions, newest first
    /// ([`appview_reads::post_versions`]). A service without AppViews reads
    /// none.
    fn post_versions<'a>(&'a self, _uri: &'a str) -> BoxFuture<'a, Result<Value, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    /// The AppView's view of the public record `uri` at `cid`
    /// ([`appview_reads::atmosphere_record_view`]).
    fn record_view<'a>(
        &'a self,
        _uri: &'a str,
        _cid: &'a str,
    ) -> BoxFuture<'a, Result<Value, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    /// The AppView's profile of `did` ([`appview_reads::profile`]).
    fn network_profile<'a>(&'a self, _did: &'a str) -> BoxFuture<'a, Result<Value, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    /// A page of an account's followers or follows, or of a public post's
    /// likes ([`appview_reads::people`]).
    fn people<'a>(
        &'a self,
        _list: List,
        _subject: &'a str,
        _cursor: Option<&'a str>,
    ) -> BoxFuture<'a, Result<People, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    /// Whether there is a post search ([`Self::search_posts`]).
    fn search_offered(&self) -> bool {
        false
    }

    /// A page of the public posts matching `q`
    /// ([`appview_reads::search_posts`]).
    fn search_posts<'a>(
        &'a self,
        _q: &'a str,
        _order: Order,
        _cursor: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Found, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    /// An inbox appeal by the signed-in member `member` with the
    /// `appealActionedSubject` body `body`, filed in the session's labeler
    /// `labeler_id` with the checks the XRPC method runs for an active
    /// member ([`crate::xrpc::inbox::appeal::appeal_on`]). A service without
    /// source clients cannot file one.
    fn inbox_appeal<'a>(
        &'a self,
        _labeler_id: i64,
        _member: &'a str,
        _body: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    /// An admitted `scheduleAction` by the signed-in member
    /// `member` (moderator+, checked by the caller) on the session's
    /// labeler `labeler_id`, exactly as the XRPC method runs it
    /// ([`crate::xrpc::scheduled::run_schedule`]). A service without source
    /// clients cannot schedule.
    fn schedule<'a>(
        &'a self,
        _labeler_id: i64,
        _member: &'a str,
        _req: crate::model::scheduled::schedule::Request,
    ) -> BoxFuture<'a, Result<crate::model::scheduled::Outcome, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    /// Every labeler identity whose key is
    /// loaded, for a labels-only labeler's manual writes. A service without
    /// them cannot write labels.
    fn labelers(&self) -> Option<crate::model::labels::Labelers> {
        None
    }

    /// An Umbrae moderation labeler's flag to a public moderation labeler,
    /// checked by the caller ([`Intake::file_flag`]). A service without
    /// source clients cannot flag.
    fn flag(
        &self,
        _flag: crate::intake::flag::Flag,
    ) -> BoxFuture<'_, Result<crate::intake::flag::Flagged, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    /// The chat service client (`[chat]`), for a chat subject's context. A
    /// service without one loads none.
    fn chat(&self) -> Option<crate::clients::chat::ChatClient> {
        None
    }
}

impl<M, I, R, A, D> UiService for EmitRoute<M, I, R, A, D>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    fn refresh<'a>(&'a self, subject: &'a Subject) -> BoxFuture<'a, Result<bool, XrpcError>> {
        Box::pin(async move {
            Intake::refresh(&*self.intake, subject, RequestBudget::start().deadline()).await
        })
    }

    fn emit(
        &self,
        role: Grants,
        ev: Event,
        raw_cids: Vec<String>,
    ) -> BoxFuture<'_, Result<i64, XrpcError>> {
        self.emit_to(role, ev, raw_cids, None)
    }

    fn emit_to(
        &self,
        role: Grants,
        mut ev: Event,
        raw_cids: Vec<String>,
        audience: Option<String>,
    ) -> BoxFuture<'_, Result<i64, XrpcError>> {
        Box::pin(async move {
            let deadline = RequestBudget::start().deadline();
            // One labeler, three layers: every event the screens write on an
            // Umbrae post or repost is its labeler's Umbrae layer's, stored
            // on that row; with the layer off it is refused, saying so.
            {
                use crate::model::labeler::umbrae_gate;
                let mut conn = self.intake.pool.acquire().await.map_err(|e| {
                    tracing::error!(event = "ui_emit_layer_failed", error = %e);
                    XrpcError::internal()
                })?;
                let umbrae = ev.subject.umbrae_uri().is_some();
                let acting = umbrae_gate::acting_for(&mut conn, ev.labeler_id, umbrae)
                    .await
                    .map_err(|e| {
                        tracing::error!(event = "ui_emit_layer_failed", error = %e);
                        XrpcError::internal()
                    })?;
                ev.labeler_id = acting
                    .id(ev.labeler_id)
                    .ok_or_else(umbrae_gate::no_umbrae_layer)?;
            }
            emit_event::admit_parsed(self, Some(role), &mut ev, &raw_cids)?;
            let emitted =
                emit_event::run_emit_to(self.clone(), ev, role, deadline, audience).await?;
            Ok(emitted.event_id)
        })
    }

    fn check(&self, role: Grants, mut ev: Event, raw_cids: Vec<String>) -> Result<(), XrpcError> {
        emit_event::admit_parsed(self, Some(role), &mut ev, &raw_cids)
    }

    fn stop(&self) -> crate::outside::Stop {
        self.app.stop.clone()
    }

    fn emit_email(
        &self,
        role: Grants,
        mut ev: Event,
    ) -> BoxFuture<'_, Result<(i64, Option<crate::communication::send::Outcome>), XrpcError>> {
        Box::pin(async move {
            let deadline = RequestBudget::start().deadline();
            emit_event::admit_parsed(self, Some(role), &mut ev, &[])?;
            let emitted = emit_event::run_emit(self.clone(), ev, role, deadline).await?;
            Ok((emitted.event_id, emitted.email))
        })
    }

    fn resolve_handle<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            self.app
                .auth
                .resolver()
                .resolve(did, crate::clients::did::Freshness::Cached)
                .await
                .ok()
                .and_then(|d| d.handle().map(str::to_owned))
        })
    }

    fn manual_reread<'a>(
        &'a self,
        uri: &'a str,
        did: &'a str,
    ) -> BoxFuture<'a, Result<(), XrpcError>> {
        Box::pin(async move {
            self.intake
                .manual_reread(uri, did)
                .await
                .map_err(crate::intake::tx_error)
        })
    }

    fn reveal_read<'a>(
        &'a self,
        uri: &'a str,
        did: &'a str,
    ) -> BoxFuture<'a, Result<ReadOutcome, sqlx::Error>> {
        Box::pin(self.intake.reveal_read(uri, did))
    }

    fn reveal_apply<'a>(
        &'a self,
        conn: &'a mut PgConnection,
        uri: &'a str,
        did: &'a str,
        outcome: &'a ReadOutcome,
    ) -> BoxFuture<'a, Result<Applied, sqlx::Error>> {
        Box::pin(self.intake.apply_reveal_fetch(conn, uri, did, outcome))
    }

    fn appview_thread<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Option<Vec<ThreadItem>>> {
        Box::pin(async move {
            for host in appview_hosts(&self.intake.config.hydration) {
                if let Some(t) = self.intake.appview.post_thread(&host, uri).await {
                    return Some(t);
                }
            }
            None
        })
    }

    fn appview_author_replies<'a>(
        &'a self,
        did: &'a str,
        cursor: Option<String>,
    ) -> BoxFuture<'a, Option<AuthorPage>> {
        Box::pin(async move {
            for host in appview_hosts(&self.intake.config.hydration) {
                if let Some(p) = self
                    .intake
                    .appview
                    .author_reply_feed(&host, did, cursor.as_deref())
                    .await
                {
                    return Some(p);
                }
            }
            None
        })
    }

    fn post_versions<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<Value, XrpcError>> {
        Box::pin(appview_reads::post_versions(&self.app, uri))
    }

    fn record_view<'a>(
        &'a self,
        uri: &'a str,
        cid: &'a str,
    ) -> BoxFuture<'a, Result<Value, XrpcError>> {
        Box::pin(appview_reads::atmosphere_record_view(
            &self.app,
            uri,
            Some(cid),
            None,
        ))
    }

    fn network_profile<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, XrpcError>> {
        Box::pin(appview_reads::profile(&self.app, did))
    }

    fn people<'a>(
        &'a self,
        list: List,
        subject: &'a str,
        cursor: Option<&'a str>,
    ) -> BoxFuture<'a, Result<People, XrpcError>> {
        Box::pin(appview_reads::people(&self.app, list, subject, cursor))
    }

    fn search_offered(&self) -> bool {
        self.app.config.hydration.search_appview_url.is_some()
    }

    fn search_posts<'a>(
        &'a self,
        q: &'a str,
        order: Order,
        cursor: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Found, XrpcError>> {
        Box::pin(appview_reads::search_posts(&self.app, q, order, cursor))
    }

    fn inbox_appeal<'a>(
        &'a self,
        labeler_id: i64,
        member: &'a str,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), XrpcError>> {
        Box::pin(async move {
            let route = crate::xrpc::inbox::appeal::AppealRoute {
                app: self.app.clone(),
                intake: self.intake.clone(),
            };
            crate::xrpc::inbox::appeal::appeal_on(&route, labeler_id, member, &body)
                .await
                .map(|_| ())
        })
    }

    fn schedule<'a>(
        &'a self,
        labeler_id: i64,
        member: &'a str,
        req: crate::model::scheduled::schedule::Request,
    ) -> BoxFuture<'a, Result<crate::model::scheduled::Outcome, XrpcError>> {
        Box::pin(crate::xrpc::scheduled::run_schedule(
            self, labeler_id, member, req,
        ))
    }

    fn labelers(&self) -> Option<crate::model::labels::Labelers> {
        Some(self.app.labelers.clone())
    }

    fn flag(
        &self,
        flag: crate::intake::flag::Flag,
    ) -> BoxFuture<'_, Result<crate::intake::flag::Flagged, XrpcError>> {
        Box::pin(async move {
            let deadline = RequestBudget::start().deadline();
            self.intake
                .file_flag(&flag, &self.app.labelers, &*self.background, deadline)
                .await
        })
    }

    fn chat(&self) -> Option<crate::clients::chat::ChatClient> {
        self.app.chat.clone()
    }
}

/// The hydration appviews, in the order they are asked: `appview_url`, then
/// `fallback_appview_url`.
fn appview_hosts(h: &crate::config::HydrationConfig) -> Vec<url::Url> {
    h.appview_url
        .iter()
        .chain(std::iter::once(&h.fallback_appview_url))
        .filter_map(|u| url::Url::parse(u.as_str()).ok())
        .collect()
}

/// The once-per-5-minutes gate of the subject screen's refresh, per
/// subject, on the process's monotonic clock (an in-memory pace, never
/// stored or compared with a stored time); and what runs one at a time per
/// member ([`Self::start`]).
#[derive(Debug, Default)]
pub struct RefreshGate {
    last: Mutex<HashMap<String, Instant>>,
    running: Mutex<HashSet<String>>,
}

/// Something running under a key of a [`RefreshGate`], until dropped.
#[derive(Debug)]
pub struct Running {
    gate: Arc<RefreshGate>,
    key: String,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.gate
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

impl RefreshGate {
    /// Start what `key` names; `None` while it is already running.
    pub fn start(self: &Arc<Self>, key: &str) -> Option<Running> {
        let new = self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned());
        new.then(|| Running {
            gate: Arc::clone(self),
            key: key.to_owned(),
        })
    }

    /// Whether `key` may be refreshed now; when it may, the time is taken.
    pub fn take(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.retain(|_, t| now.duration_since(*t) < REFRESH_EVERY);
        if last.contains_key(key) {
            return false;
        }
        last.insert(key.to_owned(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_subject_refreshes_at_most_once_per_five_minutes() {
        let g = RefreshGate::default();
        assert!(g.take("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/c/k"));
        assert!(
            !g.take("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/c/k"),
            "again at once"
        );
        assert!(
            g.take("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
            "another subject is its own"
        );
        tokio::time::advance(REFRESH_EVERY - Duration::from_secs(1)).await;
        assert!(!g.take("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/c/k"));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            g.take("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/c/k"),
            "five minutes later"
        );
    }
}
