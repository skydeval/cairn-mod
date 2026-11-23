//! What `privacy.view` hides.
//!
//! Every team role may read moderation content; `privacy.view` gates only
//! the personal data of the people moderated that is stored beside an
//! event, which no moderation decision needs:
//!
//! - an `ageAssuranceEvent`'s `initIp`, `initUa`, `completeIp` and
//!   `completeUa`;
//! - a `modEventEmail`'s `content` (the body; `subjectLine` stays, since the
//!   team writes it and the queue tells emails apart by it);
//! - a scheduled takedown's `eventData.emailContent` (`emailSubject`
//!   stays, for the same reason).
//!
//! All of them are optional in Ozone's lexicons, so a view without them
//! stays valid. A reader without the permission on the labeler gets every
//! event view, screen and scheduled-action view without them; a reader
//! with it gets Ozone's views field for field. Each view builder takes a
//! [`Privacy`], so no path can build one without deciding. Reading them is
//! not a reveal and writes no audit row. The scheduler and the other
//! system paths read the stored rows, never these views.

use serde_json::Value;

use super::roles::{Grants, Permission};

/// The age-assurance event's short type.
pub const AGE_ASSURANCE_EVENT: &str = "ageAssuranceEvent";
/// The email event's short type.
pub const EMAIL_EVENT: &str = "modEventEmail";
/// The age-assurance fields hidden without `privacy.view`.
pub const AGE_ASSURANCE_FIELDS: [&str; 4] = ["initIp", "initUa", "completeIp", "completeUa"];
/// The email event's body field.
pub const EMAIL_CONTENT: &str = "content";
/// A scheduled takedown's email body field in `eventData`.
pub const SCHEDULED_EMAIL_CONTENT: &str = "emailContent";

/// Whether a view carries the personal data stored beside events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privacy {
    /// The reader holds `privacy.view` on the labeler: Ozone's views.
    Shown,
    /// It does not: the fields above are left out.
    Hidden,
}

impl Privacy {
    /// The privacy of a reader with `grants` on the labeler (`None`, not a
    /// member there, sees nothing private).
    pub fn of(grants: Option<Grants>) -> Self {
        match grants {
            Some(g) if g.has(Permission::PrivacyView) => Self::Shown,
            Some(_) | None => Self::Hidden,
        }
    }

    /// Whether the private fields are served.
    pub fn shown(self) -> bool {
        self == Self::Shown
    }
}

/// The `event` object of a `modEventView` of short type `action`, as
/// `privacy` lets it be served.
pub fn redact_event_object(privacy: Privacy, action: &str, event: &mut Value) {
    if privacy.shown() {
        return;
    }
    let Some(obj) = event.as_object_mut() else {
        return;
    };
    match action {
        AGE_ASSURANCE_EVENT => {
            for k in AGE_ASSURANCE_FIELDS {
                obj.remove(k);
            }
        }
        EMAIL_EVENT => {
            obj.remove(EMAIL_CONTENT);
        }
        _ => {}
    }
}

/// A scheduled action's `eventData`, as `privacy` lets it be served.
pub fn redact_event_data(privacy: Privacy, data: &mut Value) {
    if privacy.shown() {
        return;
    }
    if let Some(obj) = data.as_object_mut() {
        obj.remove(SCHEDULED_EMAIL_CONTENT);
    }
}

/// What a screen shows in place of a hidden email body of `body`:
/// `N characters, hidden`.
pub fn hidden_note(body: &str) -> String {
    format!("{} characters, hidden", body.chars().count())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::auth::roles::{Perms, Role};

    #[test]
    fn privacy_view_alone_decides() {
        assert_eq!(Privacy::of(None), Privacy::Hidden);
        assert_eq!(Privacy::of(Some(Grants::owner())), Privacy::Shown);
        for (r, shown) in [
            (Role::Admin, true),
            (Role::Moderator, true),
            (Role::Triage, false),
            (Role::Verifier, false),
        ] {
            assert_eq!(Privacy::of(Some(r.into())).shown(), shown, "{r}");
        }
        // A custom role: the permission, whatever the token.
        let with = Grants {
            perms: Perms::of(&[Permission::CasesView, Permission::PrivacyView]),
            token: Role::Triage,
        };
        assert_eq!(Privacy::of(Some(with)), Privacy::Shown);
        let without = Grants {
            perms: Perms::all().minus(Perms::of(&[Permission::PrivacyView])),
            token: Role::Admin,
        };
        assert_eq!(Privacy::of(Some(without)), Privacy::Hidden);
    }

    #[test]
    fn the_private_fields_are_removed_and_nothing_else() {
        let age = json!({"$type": "tools.ozone.moderation.defs#ageAssuranceEvent",
                         "createdAt": "2026-01-01T00:00:00.000Z", "status": "assured",
                         "attemptId": "a", "initIp": "192.0.2.1", "initUa": "UA",
                         "completeIp": "192.0.2.2", "completeUa": "UA2"});
        let mut hidden = age.clone();
        redact_event_object(Privacy::Hidden, AGE_ASSURANCE_EVENT, &mut hidden);
        assert_eq!(
            hidden,
            json!({"$type": "tools.ozone.moderation.defs#ageAssuranceEvent",
                   "createdAt": "2026-01-01T00:00:00.000Z", "status": "assured",
                   "attemptId": "a"})
        );
        let mut shown = age.clone();
        redact_event_object(Privacy::Shown, AGE_ASSURANCE_EVENT, &mut shown);
        assert_eq!(shown, age);

        let email = json!({"$type": "tools.ozone.moderation.defs#modEventEmail",
                           "subjectLine": "S", "content": "<p>body</p>", "isDelivered": true});
        let mut hidden = email.clone();
        redact_event_object(Privacy::Hidden, EMAIL_EVENT, &mut hidden);
        assert_eq!(
            hidden,
            json!({"$type": "tools.ozone.moderation.defs#modEventEmail",
                   "subjectLine": "S", "isDelivered": true})
        );
        // Another type's fields of the same names are not these.
        let mut comment = json!({"comment": "c", "content": "x", "initIp": "y"});
        redact_event_object(Privacy::Hidden, "modEventComment", &mut comment);
        assert_eq!(
            comment,
            json!({"comment": "c", "content": "x", "initIp": "y"})
        );

        let data = json!({"emailSubject": "S", "emailContent": "body", "comment": "c"});
        let mut hidden = data.clone();
        redact_event_data(Privacy::Hidden, &mut hidden);
        assert_eq!(hidden, json!({"emailSubject": "S", "comment": "c"}));
        let mut shown = data.clone();
        redact_event_data(Privacy::Shown, &mut shown);
        assert_eq!(shown, data);
        assert_eq!(hidden_note("héllo"), "5 characters, hidden");
    }
}
