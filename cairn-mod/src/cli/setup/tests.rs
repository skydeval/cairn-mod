use axum::body::Body;
use axum::http::Request;
use tower_service::Service as _;

use super::*;

const DOMAIN: &str = "mod.example";
const OWNER: &str = "did:web:owner.example";

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cairn-setup-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn setup_in(dir: &Path, db_url: &str) -> (Arc<Setup>, String) {
    Setup::new(DOMAIN, dir, None, Some(dir.to_owned()), db_url)
}

/// A request as the proxy sends it for the domain over HTTPS.
fn request(method: &str, path: &str, cookie: Option<&str>, form: &str) -> Request<Body> {
    let mut r = Request::builder()
        .method(method)
        .uri(path)
        .header("host", DOMAIN)
        .header("x-forwarded-proto", "https")
        .header("content-type", "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        r = r.header("cookie", c);
    }
    r.body(Body::from(form.to_owned())).unwrap()
}

async fn send(setup: &Arc<Setup>, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let res = router(setup.clone()).call(req).await.unwrap();
    let (parts, body) = res.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    (
        parts.status,
        parts.headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// Enter `key`; the session cookie on success.
async fn enter(setup: &Arc<Setup>, key: &str) -> (StatusCode, Option<String>) {
    let (status, headers, _) = send(
        setup,
        request("POST", "/setup/key", None, &format!("key={key}")),
    )
    .await;
    let cookie = text_of(&headers, "set-cookie")
        .and_then(|c| c.split(';').next())
        .map(str::to_owned);
    (status, cookie)
}

#[tokio::test]
async fn a_wrong_key_is_refused_and_then_rate_limited() {
    let dir = temp("wrong");
    let (setup, key) = setup_in(&dir, "postgres://unused");
    for _ in 0..MAX_FAILURES {
        let (status, cookie) = enter(&setup, "not-the-key").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(cookie, None);
    }
    // Locked: even the right key waits.
    let (status, cookie) = enter(&setup, &key).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cookie, None);
    // Once the window has passed the right key is taken.
    setup.lock().failures.clear();
    let (status, cookie) = enter(&setup, &key).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let cookie = cookie.expect("a session cookie");
    assert!(cookie.starts_with("cairn_setup="));
    // The key itself is not kept, and the cookie is not the key.
    assert!(!cookie.contains(&key));
    let (status, headers, _) = send(
        &setup,
        request("POST", "/setup/key", None, &format!("key={key}")),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let flags = text_of(&headers, "set-cookie").unwrap();
    for flag in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/setup"] {
        assert!(flags.contains(flag), "{flag}: {flags}");
    }
}

#[tokio::test]
async fn every_other_route_is_closed_and_the_wizard_needs_the_key() {
    let dir = temp("closed");
    let (setup, key) = setup_in(&dir, "postgres://unused");
    for path in [
        "/ui/home",
        "/ui/configure",
        "/xrpc/com.atproto.label.queryLabels",
        "/xrpc/tools.ozone.moderation.emitEvent",
        "/.well-known/did.json",
        "/metrics",
    ] {
        let (status, _, _) = send(&setup, request("GET", path, None, "")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
    }
    // Without the key: the key form, and no step is taken or finished.
    let (status, _, body) = send(&setup, request("GET", "/setup", None, "")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Setup key") && !body.contains("Owner"));
    assert!(!body.contains(&key));
    for (path, form) in [
        ("/setup/step", format!("step=owner&v1={OWNER}")),
        ("/setup/finish", String::new()),
    ] {
        let (status, _, _) = send(&setup, request("POST", path, None, &form)).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{path}");
        let (status, _, _) = send(
            &setup,
            request("POST", path, Some("cairn_setup=guess"), &form),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SEE_OTHER,
            "{path} with a made-up cookie"
        );
    }
    assert!(setup.lock().answers.owner_did.is_empty());
    assert!(!dir.join(CONFIG_FILE).exists());

    // Only for the domain, only over HTTPS.
    let plain = Request::builder()
        .uri("/setup")
        .header("host", DOMAIN)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&setup, plain).await.0, StatusCode::BAD_REQUEST);
    let other = Request::builder()
        .uri("/setup")
        .header("host", "other.example")
        .header("x-forwarded-proto", "https")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&setup, other).await.0, StatusCode::BAD_REQUEST);

    // A form posted from another origin is refused, key or not.
    let (_, cookie) = enter(&setup, &key).await;
    let cookie = cookie.unwrap();
    for (name, value) in [
        ("origin", "https://evil.example"),
        ("sec-fetch-site", "cross-site"),
    ] {
        let mut req = request(
            "POST",
            "/setup/step",
            Some(&cookie),
            &format!("step=owner&v1={OWNER}"),
        );
        req.headers_mut()
            .insert(name, HeaderValue::from_static(value));
        assert_eq!(send(&setup, req).await.0, StatusCode::FORBIDDEN, "{name}");
    }
    assert!(setup.lock().answers.owner_did.is_empty());
}

#[test]
fn an_existing_configuration_file_bypasses_setup() {
    let dir = temp("bypass");
    let given = dir.join("given.toml");
    let setup_dir = dir.join("setup");
    std::fs::create_dir_all(&setup_dir).unwrap();
    // Neither exists: the given path (setup mode, or the usual refusal).
    assert_eq!(resolve(&given, Some(&setup_dir)), given);
    // The one setup wrote is read when --config names no file.
    std::fs::write(setup_dir.join(CONFIG_FILE), "").unwrap();
    assert_eq!(
        resolve(&given, Some(&setup_dir)),
        setup_dir.join(CONFIG_FILE)
    );
    // A file at --config always wins, and `cairn serve` goes straight to it.
    std::fs::write(&given, "").unwrap();
    assert_eq!(resolve(&given, Some(&setup_dir)), given);
    assert_eq!(resolve(&given, None), given);
    assert_eq!(
        before_serve(&given, "127.0.0.1:0".parse().unwrap()).unwrap(),
        given
    );
}

#[test]
fn the_placeholder_domain_is_not_a_domain() {
    assert!(!domain_ok(PLACEHOLDER_DOMAIN));
    assert!(!domain_ok(""));
    assert!(!domain_ok("localhost"));
    assert!(!domain_ok("https://mod.example"));
    assert!(domain_ok("mod.example"));
}

async fn database_url(pool: &sqlx::PgPool) -> String {
    let db: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(pool)
        .await
        .unwrap();
    let mut url = url::Url::parse(&std::env::var("DATABASE_URL").expect("DATABASE_URL")).unwrap();
    url.set_path(&db);
    url.to_string()
}

/// The whole wizard on an empty database: the owner is on the roster, the
/// configuration and keys load, the key is dead, and a start with members
/// and no configuration never serves the wizard.
#[crate::testing::cairn_test(migrations = false)]
async fn finishing_names_the_owner_and_ends_the_key(pool: sqlx::PgPool) {
    let dir = temp("finish");
    let url = database_url(&pool).await;
    assert!(matches!(admit(&url, &dir).await, Ok(Admit::Wizard)));
    let (setup, key) = setup_in(&dir, &url);
    let (_, cookie) = enter(&setup, &key).await;
    let cookie = cookie.unwrap();

    // A bad answer is refused and not kept.
    let (status, _, _) = send(
        &setup,
        request(
            "POST",
            "/setup/step",
            Some(&cookie),
            "step=owner&v1=did:key:z6Mkx",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, body) = send(
        &setup,
        request(
            "POST",
            "/setup/step",
            Some(&cookie),
            &format!("step=twin&v1={DOMAIN}"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    // Finishing without an owner is refused.
    let (status, _, _) = send(&setup, request("POST", "/setup/finish", Some(&cookie), "")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!dir.join(CONFIG_FILE).exists());

    for form in [
        format!("step=owner&v1={OWNER}"),
        "step=name&v1=Example+moderation".to_owned(),
        "step=cloudflare&on=on".to_owned(),
        "step=twin&skip=1".to_owned(),
        "step=prism&skip=1".to_owned(),
        "step=client&v1=client.example".to_owned(),
        "step=relays&on=on".to_owned(),
    ] {
        let (status, _, body) =
            send(&setup, request("POST", "/setup/step", Some(&cookie), &form)).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{form}: {body}");
    }
    let (status, _, body) = send(&setup, request("GET", "/setup", Some(&cookie), "")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Review") && body.contains(OWNER), "{body}");

    let (status, _, body) = send(&setup, request("POST", "/setup/finish", Some(&cookie), "")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(setup.finished());

    // The owner, and only the owner.
    let members: Vec<(String, String)> = sqlx::query_as(
        "SELECT m.did, r.built_in FROM member m JOIN role r ON r.id = m.instance_role_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(members, [(OWNER.to_owned(), "owner".to_owned())]);

    // The configuration loads as written, and its keys under the key-file
    // rules.
    let text = std::fs::read_to_string(dir.join(CONFIG_FILE)).unwrap();
    assert!(!dir.join(PENDING_FILE).exists());
    let loaded = config::load(&text, &setup.env()).unwrap();
    assert!(loaded.set_aside.is_empty(), "{:?}", loaded.set_aside);
    let c = &loaded.config;
    assert_eq!(c.service.did.as_str(), "did:web:mod.example");
    assert_eq!(c.service.public_url.as_str(), "https://mod.example");
    assert_eq!(
        c.kryphocron_labeler.did.as_str(),
        "did:web:kryphocron.mod.example"
    );
    assert!(!c.prism.is_set());
    assert_eq!(c.ui.oauth_client_name, "Example moderation");
    assert_eq!(
        c.service.horizon_url.as_deref(),
        Some("https://client.example")
    );
    assert!(c.relays.urls.is_empty());
    let public =
        crate::auth::key::SigningKey::load(c.service.signing_key_path.as_deref().unwrap()).unwrap();
    let twin = crate::auth::key::SigningKey::load(
        c.kryphocron_labeler.signing_key_path.as_deref().unwrap(),
    )
    .unwrap();
    assert!(!public.same_key(&twin));
    crate::ui::oauth::EcKey::load(&c.ui.oauth_key_path).unwrap();
    // No secret is in the configuration or on the pages.
    assert!(!text.contains(&key) && !body.contains(&key));
    // The proxy was told about Cloudflare.
    assert!(crate::proxy::cloudflare(&dir));

    // The key and the session are dead.
    let (status, cookie_again) = enter(&setup, &key).await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(cookie_again, None);
    for (method, path) in [
        ("GET", "/setup"),
        ("POST", "/setup/step"),
        ("POST", "/setup/finish"),
    ] {
        let (status, _, _) = send(
            &setup,
            request(
                method,
                path,
                Some(&cookie),
                "step=owner&v1=did:web:other.example",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{method} {path}");
    }

    // With members and no configuration, setup is refused; an interrupted
    // finish is completed instead.
    let lost = temp("finish-lost");
    assert_eq!(
        admit(&url, &lost).await.err(),
        Some(ExitCode::from(exit::CONFIG))
    );
    std::fs::write(lost.join(PENDING_FILE), &text).unwrap();
    assert!(matches!(admit(&url, &lost).await, Ok(Admit::Configured)));
    assert!(lost.join(CONFIG_FILE).exists() && !lost.join(PENDING_FILE).exists());
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM member")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
}
