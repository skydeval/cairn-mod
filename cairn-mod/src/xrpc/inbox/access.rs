//! Who reads whose inbox.
//!
//! Every inbox endpoint takes the service JWT; any authenticated
//! DID may call it, member or not ([`crate::auth::roles::NON_MEMBER_METHODS`]).
//! A read endpoint's `did` parameter names whose inbox to read: the caller's
//! own for anyone; another account's only for an active member (triage and
//! up, Ozone's `isModerator || isTriage || isAdmin`), else `403 Forbidden`
//! ("Unauthorized", as Ozone's). A preview reads only:
//! nothing it serves moves a watermark or writes a row. `updateSeen` and
//! `putNotificationPreferences` always act on the caller ([`own`]).

use axum::http::{HeaderMap, StatusCode};

use crate::auth::roles::{Grants, Permission};
use crate::error::XrpcError;
use crate::xrpc::moderation::Params;
use crate::xrpc::{AppState, caller};

/// A read endpoint's admitted viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Viewer {
    /// The verified caller.
    pub caller: String,
    /// The caller's grants; `None` for a non-member.
    pub role: Option<Grants>,
    /// Whose inbox is read: the caller's, or the previewed account's.
    pub did: String,
}

impl Viewer {
    /// Whether this is a member's preview of another account.
    pub fn is_preview(&self) -> bool {
        self.did != self.caller
    }
}

/// `403 Forbidden` ("Unauthorized"): a non-member's preview of another DID.
pub fn forbidden() -> XrpcError {
    XrpcError::new(StatusCode::FORBIDDEN, "Forbidden", Some("Unauthorized"))
}

/// The preview rule on an already verified caller.
///
/// # Errors
///
/// `403 Forbidden` for a non-member naming another DID.
pub fn admit(caller: &str, role: Option<Grants>, did: Option<&str>) -> Result<Viewer, XrpcError> {
    let did = did.unwrap_or(caller);
    // A member's preview: `cases.view`, which every role holds.
    if did != caller && !role.is_some_and(|g| g.has(Permission::CasesView)) {
        return Err(forbidden());
    }
    Ok(Viewer {
        caller: caller.to_owned(),
        role,
        did: did.to_owned(),
    })
}

/// Verify the request for `nsid` and admit its `did` preview.
///
/// # Errors
///
/// `401 AuthenticationRequired`; `403 Forbidden`.
pub async fn viewer(
    st: &AppState,
    headers: &HeaderMap,
    nsid: &str,
    p: &Params,
) -> Result<Viewer, XrpcError> {
    let c = caller(st, headers, nsid).await?;
    admit(&c.did, c.role, p.one("did"))
}

/// Verify the request for `nsid`: the caller, who is always the one acted on.
///
/// # Errors
///
/// `401 AuthenticationRequired`.
pub async fn own(st: &AppState, headers: &HeaderMap, nsid: &str) -> Result<Viewer, XrpcError> {
    let c = caller(st, headers, nsid).await?;
    admit(&c.did, c.role, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::roles::Role;

    #[test]
    fn the_preview_matrix() {
        let me = "did:plc:mezaaaaaaaaaaaaaaaaaaaaa";
        let other = "did:plc:otherzaaaaaaaaaaaaaaaaaa";
        let v = admit(me, None, None).unwrap();
        assert_eq!((v.did.as_str(), v.is_preview()), (me, false));
        assert_eq!(
            admit(me, None, Some(me)).unwrap().did,
            me,
            "own DID, anyone"
        );
        let e = admit(me, None, Some(other)).unwrap_err();
        assert_eq!(e.status(), StatusCode::FORBIDDEN);
        assert_eq!(e.body().error, "Forbidden");
        assert_eq!(e.body().message.as_deref(), Some("Unauthorized"));
        for r in [Role::Triage, Role::Moderator, Role::Admin] {
            let v = admit(me, Some(r.into()), Some(other)).unwrap();
            assert_eq!(v.did, other);
            assert!(v.is_preview());
        }
    }
}
