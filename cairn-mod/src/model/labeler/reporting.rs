//! Who may report to a moderation labeler: the opt-in "community only"
//! setting.
//!
//! By default a moderation labeler takes `createReport` from any app and any
//! PDS. With **community only** ticked, cairn accepts a report only when the
//! PDS-signed service JWT carries the community claim
//! ([`crate::auth::service::COMMUNITY_CLAIM`]) and its value is one of the
//! labeler's accepted clients ([`Reporting::accepted_clients`], by default
//! [`DEFAULT_CLIENTS`]). An Aurora Locus PDS adds that claim when it proxies
//! `createReport` for an OAuth session: the session's OAuth `client_id`.
//! Any other report is refused with `403 CommunityOnly` before anything is
//! read or written ([`check`]).
//!
//! **Hiding from other apps** ([`Reporting::hides_from_other_apps`]): while
//! community only, the labeler may also publish its `app.bsky.labeler.service`
//! with `reasonTypes`, `subjectTypes` and `subjectCollections` present and
//! empty, as a twin's are, so other apps do not offer it for reports. Off by
//! default: the record keeps its normal lists.
//!
//! Each change is one transaction that writes a `config_change` row
//! (`labeler_reporting_changed`) and sends the registry's notification
//! ([`save`]).

use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;

use super::setup::SetupError;
use crate::db::OrderedTx;
use crate::db::audit::{NewConfigChange, append_config_change};
use crate::error::XrpcError;

/// The accepted community clients when a labeler names none: the OAuth
/// `client_id`s of the Zenith client, then of the Horizon client (web, then
/// native).
pub const DEFAULT_CLIENTS: [&str; 3] = [
    "https://atzenith.social/client-metadata.json",
    "https://nearhorizon.app/oauth-client-metadata.json",
    "https://nearhorizon.app/oauth-client-metadata-native.json",
];

/// The most accepted clients a labeler may list.
pub const MAX_CLIENTS: usize = 16;

/// The audit kind of a change.
pub const AUDIT_KIND: &str = "labeler_reporting_changed";

/// The refusal's XRPC error name.
pub const REFUSAL: &str = "CommunityOnly";

/// The refusal's message.
pub const REFUSAL_MESSAGE: &str =
    "This labeler accepts reports only from community members signed in through an accepted app";

/// A labeler's reporting setting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reporting {
    /// Reports only with the community claim.
    pub community_only: bool,
    /// The accepted claim values; `None` for [`DEFAULT_CLIENTS`].
    pub clients: Option<Vec<String>>,
    /// While community only, publish empty report lists.
    pub hide_other_apps: bool,
}

impl Reporting {
    /// The claim values accepted.
    pub fn accepted_clients(&self) -> Vec<&str> {
        match &self.clients {
            Some(c) => c.iter().map(String::as_str).collect(),
            None => DEFAULT_CLIENTS.to_vec(),
        }
    }

    /// Whether the published record carries empty report lists.
    pub fn hides_from_other_apps(&self) -> bool {
        self.community_only && self.hide_other_apps
    }

    /// Whether a caller whose verified token carried `client` (the
    /// community claim's value) may report.
    pub fn admits(&self, client: Option<&str>) -> bool {
        !self.community_only || client.is_some_and(|c| self.accepted_clients().contains(&c))
    }
}

/// `403 CommunityOnly`.
pub fn refusal() -> XrpcError {
    XrpcError::new(StatusCode::FORBIDDEN, REFUSAL, Some(REFUSAL_MESSAGE))
}

/// The `createReport` check: `Ok` when `reporting` admits a caller whose
/// verified token carried `client`.
///
/// # Errors
///
/// [`refusal`].
pub fn check(reporting: &Reporting, client: Option<&str>) -> Result<(), XrpcError> {
    if reporting.admits(client) {
        Ok(())
    } else {
        Err(refusal())
    }
}

/// Parse an accepted-clients list typed one per line: blank lines dropped,
/// each an `https://` URL; an empty list is `None` (the default).
///
/// # Errors
///
/// A line that is not an `https://` URL, or more than [`MAX_CLIENTS`].
pub fn parse_clients(text: &str) -> Result<Option<Vec<String>>, String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let ok = url::Url::parse(line).is_ok_and(|u| u.scheme() == "https" && u.host().is_some());
        if !ok {
            return Err(format!(
                "{line} is not an https:// URL; each line is one app's OAuth client_id."
            ));
        }
        if !out.iter().any(|c| c == line) {
            out.push(line.to_owned());
        }
    }
    if out.len() > MAX_CLIENTS {
        return Err(format!("List at most {MAX_CLIENTS} apps."));
    }
    Ok((!out.is_empty()).then_some(out))
}

/// Store labeler `labeler_id`'s setting, with its `config_change` row and
/// the registry notification. `hide_other_apps` is stored unset when
/// `community_only` is.
///
/// # Errors
///
/// [`SetupError::Refused`]: no such labeler, or a labels-only labeler (it
/// takes no reports); a database error.
pub async fn save(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    r: &Reporting,
) -> Result<(), SetupError> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await?;
    let conn = tx.after_chain_tip()?;
    let before: Option<(String, bool, Option<Vec<String>>, bool)> = sqlx::query_as(
        "SELECT kind, report_community_only, report_community_clients, report_hide_other_apps
         FROM labeler WHERE id = $1 FOR UPDATE",
    )
    .bind(labeler_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((kind, was_only, was_clients, was_hide)) = before else {
        tx.rollback().await?;
        return Err(SetupError::Refused("No such labeler.".into()));
    };
    if kind != "moderation" {
        tx.rollback().await?;
        return Err(SetupError::Refused(
            "A labels-only labeler takes no reports.".into(),
        ));
    }
    let hide = r.community_only && r.hide_other_apps;
    sqlx::query(
        "UPDATE labeler SET report_community_only = $2, report_community_clients = $3,
                            report_hide_other_apps = $4
         WHERE id = $1",
    )
    .bind(labeler_id)
    .bind(r.community_only)
    .bind(&r.clients)
    .bind(hide)
    .execute(&mut *conn)
    .await?;
    super::notify(&mut *conn, labeler_id).await?;
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(labeler_id),
            actor: actor.to_owned(),
            kind: AUDIT_KIND.to_owned(),
            body: json!({
                "before": {
                    "community_only": was_only,
                    "clients": was_clients,
                    "hide_other_apps": was_hide,
                },
                "after": {
                    "community_only": r.community_only,
                    "clients": r.clients,
                    "hide_other_apps": hide,
                },
            }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_admits_anyone_and_community_only_needs_an_accepted_client() {
        let open = Reporting::default();
        assert!(open.admits(None));
        assert!(open.admits(Some("https://other.example/client.json")));
        let only = Reporting {
            community_only: true,
            ..Reporting::default()
        };
        assert!(!only.admits(None));
        assert!(!only.admits(Some("https://other.example/client.json")));
        for c in DEFAULT_CLIENTS {
            assert!(only.admits(Some(c)), "{c}");
        }
        let custom = Reporting {
            community_only: true,
            clients: Some(vec!["https://app.example/c.json".into()]),
            ..Reporting::default()
        };
        assert!(custom.admits(Some("https://app.example/c.json")));
        assert!(
            !custom.admits(Some(DEFAULT_CLIENTS[0])),
            "replaces the default"
        );
        let e = check(&only, None).unwrap_err();
        assert_eq!(
            (e.status().as_u16(), &*e.body().error),
            (403, "CommunityOnly")
        );
        assert!(!open.hides_from_other_apps());
        let hidden = Reporting {
            hide_other_apps: true,
            ..only.clone()
        };
        assert!(hidden.hides_from_other_apps());
        let not_only = Reporting {
            community_only: false,
            ..hidden
        };
        assert!(
            !not_only.hides_from_other_apps(),
            "hiding needs community only"
        );
    }

    #[test]
    fn the_default_clients_are_zenith_and_horizon() {
        let only = Reporting {
            community_only: true,
            ..Reporting::default()
        };
        for c in [
            "https://atzenith.social/client-metadata.json",
            "https://nearhorizon.app/oauth-client-metadata.json",
            "https://nearhorizon.app/oauth-client-metadata-native.json",
        ] {
            assert!(only.admits(Some(c)), "{c}");
        }
        assert_eq!(only.accepted_clients().len(), 3);
    }

    #[test]
    fn clients_parse_one_https_url_per_line() {
        assert_eq!(parse_clients("  \n").unwrap(), None);
        assert_eq!(
            parse_clients("https://a.example/c.json\n\nhttps://a.example/c.json\n").unwrap(),
            Some(vec!["https://a.example/c.json".to_owned()])
        );
        assert!(parse_clients("http://a.example/c.json").is_err());
        assert!(parse_clients("not a url").is_err());
    }
}
