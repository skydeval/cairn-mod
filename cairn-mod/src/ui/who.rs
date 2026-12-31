//! The sidebar's member line: the signed-in member's handle, verified both
//! ways (the handle names the DID, and the DID's document claims the
//! handle), and the role that matters.
//!
//! Each session's line is cached in memory, keyed by the session's CSRF
//! token (which every page already carries), for [`FRESH`]. The stored
//! `member.handle` is the first handle tried, then the DID document's
//! `alsoKnownAs`; the DID is shown until one verifies, or when none does.
//! The check runs in the background, so no page waits for it; it runs only
//! once [`install`] has been given the sign-in flows (`cairn serve`).
//!
//! The line also names the labeler the session is working on, read at each
//! request, so every screen says which labeler an action lands on, and whether
//! the member may open the Openings log, for its menu entry.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use sqlx::PgPool;

use super::Flows;
use super::session::Session;
use crate::auth::roles::Permission;
use crate::clients::did::Freshness;

/// How long a session's line is kept before it is read again.
pub const FRESH: Duration = Duration::from_secs(600);
/// Lines kept at most before old ones are dropped.
const MAX: usize = 10_000;

#[derive(Debug, Clone)]
struct Line {
    did: String,
    /// The verified handle.
    handle: Option<String>,
    /// The instance role (its name, and whether it is the built-in owner),
    /// read at each request.
    instance: Option<(String, bool)>,
    /// The name of the labeler the session works on (an Umbrae layer's
    /// labeler's name for its layer), read at each request.
    labeler: Option<String>,
    /// Its instance role holds a permission of the openings log, read at each
    /// request.
    openings: bool,
    /// When the handle was last checked.
    at: Instant,
}

static LINES: LazyLock<Mutex<HashMap<String, Line>>> = LazyLock::new(Mutex::default);
static FLOWS: OnceLock<Flows> = OnceLock::new();

fn lines() -> std::sync::MutexGuard<'static, HashMap<String, Line>> {
    LINES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Verify handles through `flows` from now on (the member line, and every
/// screen's accounts: [`super::handles`]).
pub fn install(flows: Flows) {
    let _ = FLOWS.set(flows);
}

/// The flows handles are verified through, once installed.
pub fn flows() -> Option<&'static Flows> {
    FLOWS.get()
}

/// The badge for a member whose instance role is `instance` (its name and
/// whether it is the built-in owner) and whose role here is `here`.
fn badge_of(instance: Option<(String, bool)>, here: &str) -> String {
    match instance {
        Some((_, true)) => "owner".into(),
        Some((name, false)) if name != here => format!("{name} · {here}"),
        _ => here.to_owned(),
    }
}

/// Note session `s` for its pages' member line: read its instance role
/// and, when not checked in the last [`FRESH`], start verifying a handle in
/// the background.
///
/// # Errors
///
/// A database error.
pub async fn note(pool: &PgPool, s: &Session) -> Result<(), sqlx::Error> {
    type Row = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        bool,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT m.handle, ir.name, ir.built_in::text,
                (SELECT coalesce(p.display_name, l.display_name) FROM labeler l
                 LEFT JOIN labeler p ON p.id = l.umbrae_twin_of WHERE l.id = $2),
                coalesce(ir.permissions && $3, false)
         FROM member m
         LEFT JOIN role ir ON ir.id = m.instance_role_id WHERE m.did = $1",
    )
    .bind(&s.did)
    .bind(s.labeler_id)
    .bind([Permission::OpeningsView, Permission::OpeningsManage].map(Permission::id))
    .fetch_optional(pool)
    .await?;
    let (stored, instance, built_in, labeler, openings) = row.unwrap_or_default();
    let instance = instance.map(|n| (n, built_in.as_deref() == Some("owner")));
    let check = {
        let mut all = lines();
        let previous = all.get(&s.csrf).filter(|p| p.did == s.did).cloned();
        let check = previous.as_ref().is_none_or(|p| p.at.elapsed() >= FRESH);
        if previous.is_none() && all.len() >= MAX {
            all.retain(|_, l| l.at.elapsed() < FRESH * 6);
        }
        all.insert(
            s.csrf.clone(),
            Line {
                did: s.did.clone(),
                // Until verified again, the handle verified before.
                handle: previous.as_ref().and_then(|p| p.handle.clone()),
                instance,
                labeler,
                openings,
                at: match &previous {
                    Some(p) if !check => p.at,
                    _ => Instant::now(),
                },
            },
        );
        check
    };
    if !check {
        return Ok(());
    }
    if let Some(flows) = FLOWS.get() {
        let (flows, key, did) = (flows.clone(), s.csrf.clone(), s.did.clone());
        tokio::spawn(async move {
            let handle = verified_handle(&flows, &did, stored.as_deref()).await;
            if let Some(l) = lines().get_mut(&key)
                && l.did == did
            {
                l.handle = handle;
            }
        });
    }
    Ok(())
}

/// The handle of `did` that verifies both ways: `stored` first, then the
/// DID document's `alsoKnownAs`; `None` when neither does.
pub async fn verified_handle(flows: &Flows, did: &str, stored: Option<&str>) -> Option<String> {
    let mut candidates: Vec<String> = stored.map(str::to_owned).into_iter().collect();
    if let Ok(doc) = flows.resolver().resolve(did, Freshness::Cached).await
        && let Some(h) = doc.handle()
        && !candidates.iter().any(|c| c == h)
    {
        candidates.push(h.to_owned());
    }
    for c in candidates {
        if let Ok(a) = flows.account(&c).await
            && a.did == did
        {
            return a.handle;
        }
    }
    None
}

/// The member line's name for the session whose CSRF token is `csrf`: its
/// verified handle, else `did`.
pub fn name(csrf: impl AsRef<str>, did: impl AsRef<str>) -> String {
    let did = did.as_ref();
    lines()
        .get(csrf.as_ref())
        .filter(|l| l.did == did)
        .and_then(|l| l.handle.clone())
        .unwrap_or_else(|| did.to_owned())
}

/// The member line's role badge for that session: the instance role that
/// matters (the owner sees `owner`), else `role`.
pub fn badge(csrf: impl AsRef<str>, role: impl AsRef<str>) -> String {
    let instance = lines().get(csrf.as_ref()).and_then(|l| l.instance.clone());
    badge_of(instance, role.as_ref())
}

/// The name of the labeler the session whose CSRF token is `csrf` works
/// on; empty before its first request is noted.
pub fn labeler(csrf: impl AsRef<str>) -> String {
    lines()
        .get(csrf.as_ref())
        .and_then(|l| l.labeler.clone())
        .unwrap_or_default()
}

/// Whether the menu shows the Openings log for that session: its member's
/// instance role holds `openings.view` or `openings.manage`.
pub fn openings(csrf: impl AsRef<str>) -> bool {
    lines().get(csrf.as_ref()).is_some_and(|l| l.openings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_owner_sees_owner() {
        assert_eq!(badge_of(Some(("owner".into(), true)), "admin"), "owner");
        assert_eq!(
            badge_of(Some(("lead".into(), false)), "moderator"),
            "lead · moderator"
        );
        assert_eq!(badge_of(None, "triage"), "triage");
    }

    /// A stored handle that verifies both ways is shown; one the DID's
    /// document does not claim is not, and the DID is.
    #[tokio::test]
    async fn a_handle_is_shown_only_once_it_verifies_both_ways() {
        use std::sync::Arc;

        use crate::clients::did::DidResolver;
        use crate::clients::handle::HandleResolver;
        use crate::clients::http::{FetchPolicy, HttpClient};
        use crate::testing::{Reply, StubServer};
        use crate::ui::oauth::{Client, EcKey};
        let did = "did:plc:sidebarmemberzaaaaaaaaaa";
        let stub = StubServer::start().await;
        let base = url::Url::parse(&stub.url()).unwrap();
        let http = HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        });
        let resolver = DidResolver::with(
            http.clone(),
            base.clone(),
            Arc::new(crate::clock::ManualClock::at(chrono::Utc::now())),
        );
        let records = HashMap::from([
            ("_atproto.me.test".to_owned(), vec![format!("did={did}")]),
            ("_atproto.liar.test".to_owned(), vec![format!("did={did}")]),
        ]);
        let handles = HandleResolver::new(http.clone())
            .with_txt_records(records)
            .with_https_host(base);
        let loaded = crate::testing::config_with("postgres://u@h/d", "/k", "");
        let client = Arc::new(Client::new(
            &loaded.config,
            EcKey::from_bytes(&[9u8; 32]).unwrap(),
        ));
        let flows = Flows::new(client, http, resolver).with_handles(handles);
        stub.script(
            "GET",
            &format!("/{did}"),
            [Reply::json(
                200,
                &serde_json::json!({"id": did, "alsoKnownAs": ["at://me.test"], "service": []}),
            )],
        );
        assert_eq!(
            verified_handle(&flows, did, Some("liar.test"))
                .await
                .as_deref(),
            Some("me.test"),
            "the stored one fails; the document's verifies"
        );
        assert_eq!(
            verified_handle(&flows, did, Some("me.test"))
                .await
                .as_deref(),
            Some("me.test")
        );
        // Not cached for this session: the DID.
        assert_eq!(name("no-such-session", did), did);
        lines().insert(
            "a-session".into(),
            Line {
                did: did.into(),
                handle: Some("me.test".into()),
                instance: Some(("owner".into(), true)),
                labeler: Some("Example moderation".into()),
                openings: true,
                at: Instant::now(),
            },
        );
        assert_eq!(name("a-session", did), "me.test");
        assert_eq!(badge("a-session", "admin"), "owner");
        assert_eq!(labeler("a-session"), "Example moderation");
        assert_eq!(labeler("no-such-session"), "");
        assert!(openings("a-session"));
        assert!(!openings("no-such-session"));
        assert_eq!(
            name("a-session", "did:plc:someoneelsezaaaaaaaaaaaa"),
            "did:plc:someoneelsezaaaaaaaaaaaa"
        );
    }
}
