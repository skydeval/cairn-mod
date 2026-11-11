//! `cairn stubs` (the `stubs` feature only): run every verification stub
//! ([`crate::stubs`]) on consecutive ports from `--base`, print their URLs,
//! and serve until interrupted.
//!
//! The last port is the TLS media source ([`crate::stubs::tls`]): its test
//! CA is made fresh each run and written to `--tls-ca-out`, so `cairn
//! serve` is started (or restarted) after the stubs.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use crate::stubs::{self, Ctl};

/// Run the stubs.
pub fn run(base: SocketAddr, tls_ca_out: Option<PathBuf>, tls_record_bytes: usize) -> ExitCode {
    let ca_out = tls_ca_out.unwrap_or_else(|| std::env::temp_dir().join("cairn-stub-ca.pem"));
    let tls = stubs::tls::TestTls::generate();
    if let Err(e) = std::fs::write(&ca_out, tls.ca_pem()) {
        eprintln!(
            "cairn stubs: cannot write the TLS test CA to {}: {}",
            ca_out.display(),
            e.kind()
        );
        return ExitCode::from(73);
    }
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
        let all = [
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
        let mut tasks = Vec::new();
        let mut next = 0u16;
        for (i, (name, app)) in (0u16..).zip(all) {
            let (addr, task) = stubs::spawn(app, at(i)).await;
            println!("{name}: http://{addr} (control: /_stub/state, /_stub/log)");
            tasks.push(task);
            next = i + 1;
        }
        let media_tls = Ctl::new(stubs::media::initial());
        let (addr, task) = stubs::tls::spawn(
            stubs::media::router(media_tls.clone()),
            at(next),
            &tls,
            tls_record_bytes,
            media_tls,
        )
        .await;
        println!(
            "media sources (TLS, {tls_record_bytes}-byte records, ALPN h2 and http/1.1): \
             https://{addr} (control: /_stub/state, /_stub/log; CA for [dev] media_root_ca: {})",
            ca_out.display()
        );
        if !stubs::tls::names_ip(addr.ip()) {
            println!(
                "  note: the TLS stub's certificate names 127.0.0.1, ::1 and localhost only, not {}",
                addr.ip()
            );
        }
        tasks.push(task);
        tasks.push(tokio::spawn(stubs::labels::run(labels)));
        let _ = tokio::signal::ctrl_c().await;
        for t in tasks {
            t.abort();
        }
        ExitCode::SUCCESS
    })
}
