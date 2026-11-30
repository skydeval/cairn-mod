//! Configure → Client: who may set it, what an address is normalised to and
//! what is refused, the saved value before the file's, and the links.

use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::ui::reports_tests::{ADMIN, MODERATOR, env, signed_in_as};

const DID: &str = "did:plc:azaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn an_address_is_normalised_or_refused() {
    for typed in [
        "zenith.example.com",
        " https://zenith.example.com/ ",
        "HTTPS://Zenith.Example.Com",
    ] {
        assert_eq!(
            normalise(typed).as_deref(),
            Ok("https://zenith.example.com"),
            "{typed}"
        );
    }
    assert_eq!(
        normalise("bsky.app:8443").as_deref(),
        Ok("https://bsky.app:8443")
    );
    for typed in [
        "",
        "http://zenith.example.com",
        "ftp://zenith.example.com",
        "javascript:alert(1)",
        "zenith.example.com/profile",
        "https://zenith.example.com/?x=1",
        "https://zenith.example.com/#top",
        "https://user:pw@zenith.example.com",
        "two words.example",
        "https://",
    ] {
        assert!(normalise(typed).is_err(), "{typed}");
    }
    assert_eq!(name("  Zenith "), Ok(Some("Zenith".to_owned())));
    assert_eq!(name(" "), Ok(None));
    assert!(name(&"n".repeat(MAX_NAME + 1)).is_err());
    assert!(name("a\nb").is_err());
}

#[test]
fn links_follow_the_client_and_its_checkbox() {
    let public = Subject::record(&format!("at://{DID}/app.bsky.feed.post/3kx")).unwrap();
    let kryphocron =
        Subject::record(&format!("at://{DID}/tools.kryphocron.feed.postPrivate/3ky")).unwrap();
    let account = Subject::account(DID).unwrap();
    let mut c = Client {
        url: "https://zenith.example.com".to_owned(),
        name: "Zenith".to_owned(),
        layers: true,
    };
    assert_eq!(
        link(Some(&c), &public),
        format!("https://zenith.example.com/profile/{DID}/post/3kx")
    );
    assert_eq!(
        link(Some(&c), &account),
        format!("https://zenith.example.com/profile/{DID}")
    );
    assert_eq!(
        link(Some(&c), &kryphocron),
        format!("https://zenith.example.com/profile/{DID}/ppost/3ky")
    );
    c.layers = false;
    assert_eq!(link(Some(&c), &kryphocron), "");
    assert_eq!(
        link(Some(&c), &public),
        format!("https://zenith.example.com/profile/{DID}/post/3kx")
    );
    assert_eq!(link(None, &public), "");
    assert_eq!(link(None, &account), "");
}

async fn kinds(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT kind FROM config_change WHERE labeler_id IS NULL ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Only a member who sets up the primary labeler saves or clears; a save is
/// normalised, audited and in force at once, before the file's value;
/// clearing returns to the file's, or to none.
#[crate::testing::cairn_test]
async fn the_saved_client_is_gated_and_beats_the_file(pool: PgPool) {
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let file = Some("https://horizon.example.com/");

    // Nothing saved: the file's, named Horizon, with every layer; or none.
    assert_eq!(effective(&pool, None).await.unwrap(), None);
    assert_eq!(
        effective(&pool, file).await.unwrap(),
        Some(Client {
            url: "https://horizon.example.com".to_owned(),
            name: "Horizon".to_owned(),
            layers: true,
        })
    );

    // A moderator reads the screen and changes nothing.
    let (s, body) = e.get(PATH, &m).await;
    assert_eq!(s, 200, "{body}");
    assert!(body.contains("No client is set"), "{body}");
    assert!(!body.contains("Save client"), "{body}");
    let (s, _, _) = e
        .post(
            PATH,
            &m,
            &[("csrf", m.csrf.as_str()), ("url", "zenith.example.com")],
        )
        .await;
    assert_eq!(s, 403);
    assert_eq!(stored(&pool).await.unwrap(), None);

    // A refused address saves nothing.
    let (s, _, body) = e
        .post(
            PATH,
            &a,
            &[
                ("csrf", a.csrf.as_str()),
                ("url", "http://zenith.example.com"),
            ],
        )
        .await;
    assert_eq!(s, 400, "{body}");
    assert_eq!(stored(&pool).await.unwrap(), None);
    assert!(kinds(&pool).await.is_empty());

    // An admin's save: normalised, the host as the name, the checkbox off.
    let (s, loc, body) = e
        .post(
            PATH,
            &a,
            &[("csrf", a.csrf.as_str()), ("url", "zenith.example.com")],
        )
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/configure/client?outcome=saved"),
        "{body}"
    );
    let want = Client {
        url: "https://zenith.example.com".to_owned(),
        name: "zenith.example.com".to_owned(),
        layers: false,
    };
    assert_eq!(effective(&pool, file).await.unwrap(), Some(want.clone()));
    assert_eq!(effective(&pool, None).await.unwrap(), Some(want));
    let (_, body) = e.get(PATH, &a).await;
    assert!(body.contains("Open in zenith.example.com"), "{body}");
    assert!(body.contains("On this screen by"), "{body}");

    // Saved again with a name and the checkbox.
    let (s, _, body) = e
        .post(
            PATH,
            &a,
            &[
                ("csrf", a.csrf.as_str()),
                ("url", "https://zenith.example.com/"),
                ("name", "Zenith"),
                ("layers", "on"),
            ],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(
        effective(&pool, file).await.unwrap(),
        Some(Client {
            url: "https://zenith.example.com".to_owned(),
            name: "Zenith".to_owned(),
            layers: true,
        })
    );

    // A moderator cannot clear it; an admin can, back to the file's.
    let (s, _, _) = e
        .post(PATH, &m, &[("csrf", m.csrf.as_str()), ("op", "clear")])
        .await;
    assert_eq!(s, 403);
    assert!(stored(&pool).await.unwrap().is_some());
    let (s, _, body) = e
        .post(PATH, &a, &[("csrf", a.csrf.as_str()), ("op", "clear")])
        .await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(effective(&pool, None).await.unwrap(), None);
    assert_eq!(
        effective(&pool, file).await.unwrap().map(|c| c.name),
        Some("Horizon".to_owned())
    );
    assert_eq!(kinds(&pool).await, vec![SET, SET, CLEARED]);
}
