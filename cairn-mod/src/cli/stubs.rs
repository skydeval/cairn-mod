//! `cairn stubs` (the `stubs` feature only): run every test stub
//! ([`crate::stubs`]) on consecutive ports from `--base`, print their URLs,
//! and serve until interrupted (or until the process is stopped).
//!
//! One test CA is made fresh each run: it signs the TLS media source's
//! certificate and the https front's, which names `localhost`, the
//! loopback addresses and each `--tls-name`. It is written to
//! `--tls-ca-out` and served by every stub at `GET /_stub/ca.pem`, so
//! `cairn serve` is started (or restarted) after the stubs.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use axum::Router;
use axum::routing::get;

use crate::stubs::{self, Ctl};

/// What `cairn stubs` was asked for.
#[derive(Debug, Clone)]
pub struct Options {
    /// The first port's address.
    pub base: SocketAddr,
    /// Where to write the test CA (PEM).
    pub tls_ca_out: Option<PathBuf>,
    /// Plaintext bytes per TLS record on the TLS media source.
    pub tls_record_bytes: usize,
    /// The https front's address (default: the port after the last
    /// plain stub).
    pub https: Option<SocketAddr>,
    /// DNS names the https front's certificate names besides `localhost`.
    pub tls_names: Vec<String>,
}

/// The offset of the https front's default port from `--base`.
pub const HTTPS_OFFSET: u16 = 16;

/// `router` with the `/_stub/ca.pem` route.
fn with_ca(router: Router, pem: &str) -> Router {
    let pem = pem.to_owned();
    router.route(
        "/_stub/ca.pem",
        get(move || {
            let pem = pem.clone();
            async move { ([("content-type", "application/x-pem-file")], pem) }
        }),
    )
}

/// Run the stubs.
pub fn run(opts: Options) -> ExitCode {
    let mut names = vec![
        stubs::web::BUNNY_HOST.to_owned(),
        stubs::web::CLOUDFRONT_HOST.to_owned(),
    ];
    names.extend(opts.tls_names.iter().cloned());
    let ca_out = opts
        .tls_ca_out
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("cairn-stub-ca.pem"));
    let tls = stubs::tls::TestTls::generate_for(&names);
    let pem = tls.ca_pem();
    if let Err(e) = std::fs::write(&ca_out, &pem) {
        eprintln!(
            "cairn stubs: cannot write the TLS test CA to {}: {}",
            ca_out.display(),
            e.kind()
        );
        return ExitCode::from(73);
    }
    let base = opts.base;
    super::runtime().block_on(async move {
        let at = |i: u16| SocketAddr::new(base.ip(), base.port() + i);
        let labels = Ctl::new(stubs::labels::initial());
        let prism = Ctl::new(stubs::prism::initial());
        let plc = Ctl::new(stubs::plc::initial());
        let relays = [
            Ctl::new(stubs::relay::initial()),
            Ctl::new(stubs::relay::initial()),
        ];
        // The PDS stub forwards PLC operations to the PLC stub and sends its
        // `#identity` frames through both relay stubs.
        let links = stubs::pds::Links {
            prism: Some(prism.clone()),
            plc: Some(plc.clone()),
            relays: relays.to_vec(),
        };
        let [relay_one, relay_two] = relays;
        let bunny = Ctl::new(stubs::cdn::bunny_initial());
        let cloudfront = Ctl::new(stubs::cdn::cloudfront_initial());
        let first = [
            ("prism (E1, E5)", stubs::prism::router(prism.clone())),
            (
                "pds (with OAuth and the PLC calls)",
                stubs::pds::router_linked(Ctl::new(stubs::pds::initial()), links),
            ),
            ("plc", stubs::plc::router(plc)),
            ("relay one", stubs::relay::router(relay_one)),
            ("relay two", stubs::relay::router(relay_two)),
            (
                "media sources",
                stubs::media::router(Ctl::new(stubs::media::initial())),
            ),
            ("label consumer", stubs::labels::router(labels.clone())),
            (
                "test labeler",
                stubs::labeler::router(Ctl::new(stubs::labeler::initial())),
            ),
        ];
        let after = [
            (
                "chat",
                stubs::chat::router(Ctl::new(stubs::chat::initial())),
            ),
            (
                "divert",
                stubs::divert::router(Ctl::new(stubs::divert::initial())),
            ),
            (
                "appview",
                stubs::appview::router(Ctl::new(stubs::appview::initial())),
            ),
            (
                "jetstream (ws)",
                stubs::jetstream::router(Ctl::new(stubs::jetstream::initial())),
            ),
            ("bunny", stubs::cdn::bunny_router(bunny.clone())),
            (
                "cloudfront",
                stubs::cdn::cloudfront_router(cloudfront.clone()),
            ),
            (
                "video invalidation",
                stubs::cdn::video_router(Ctl::new(stubs::cdn::video_initial())),
            ),
        ];
        let mut tasks = Vec::new();
        let plain = (0u16..).zip(first).chain((9u16..).zip(after));
        for (i, (name, app)) in plain {
            let (addr, task) = stubs::spawn(with_ca(app, &pem), at(i)).await;
            println!("{name}: http://{addr} (control: /_stub/state, /_stub/log)");
            tasks.push(task);
        }
        let media_tls = Ctl::new(stubs::media::initial());
        let (addr, task) = stubs::tls::spawn(
            with_ca(stubs::media::router(media_tls.clone()), &pem),
            at(8),
            &tls,
            opts.tls_record_bytes,
            media_tls,
        )
        .await;
        println!(
            "media sources (TLS, {}-byte records, ALPN h2 and http/1.1): \
             https://{addr} (control: /_stub/state, /_stub/log; CA for [dev] media_root_ca: {})",
            opts.tls_record_bytes,
            ca_out.display()
        );
        if !stubs::tls::names_ip(addr.ip()) {
            println!(
                "  note: the TLS stubs' certificate names 127.0.0.1, ::1, localhost and the \
                 --tls-name hosts only, not {}",
                addr.ip()
            );
        }
        tasks.push(task);
        // The https front: `did:web` documents for the named hosts, and the
        // Bunny and CloudFront stubs under their own API hosts.
        let web = Ctl::new(stubs::web::initial());
        let front = stubs::web::dispatch(
            vec![
                (
                    stubs::web::BUNNY_HOST.to_owned(),
                    stubs::cdn::bunny_router(bunny),
                ),
                (
                    stubs::web::CLOUDFRONT_HOST.to_owned(),
                    stubs::cdn::cloudfront_router(cloudfront),
                ),
            ],
            with_ca(stubs::web::router(web.clone()), &pem),
        );
        let (addr, task) = stubs::tls::spawn(
            front,
            opts.https.unwrap_or_else(|| at(HTTPS_OFFSET)),
            &tls,
            16 * 1024,
            web,
        )
        .await;
        println!(
            "https front (did:web documents; {} and {} by Host): https://{addr} \
             (names: {})",
            stubs::web::BUNNY_HOST,
            stubs::web::CLOUDFRONT_HOST,
            names.join(", ")
        );
        tasks.push(task);
        tasks.push(tokio::spawn(stubs::labels::run(labels)));
        wait_for_stop().await;
        for t in tasks {
            t.abort();
        }
        ExitCode::SUCCESS
    })
}

/// An interrupt or a termination signal (a container being stopped).
async fn wait_for_stop() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = term => {}
    }
}
