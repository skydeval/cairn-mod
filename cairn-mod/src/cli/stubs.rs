//! `cairn stubs` (the `stubs` feature only): run every verification stub
//! ([`crate::stubs`]) on consecutive ports from `--base`, print their URLs,
//! and serve until interrupted.

use std::net::SocketAddr;
use std::process::ExitCode;

use crate::stubs::{self, Ctl};

/// Run the stubs.
pub fn run(base: SocketAddr) -> ExitCode {
    super::runtime().block_on(async move {
        let at = |i: u16| SocketAddr::new(base.ip(), base.port() + i);
        let labels = Ctl::new(stubs::labels::initial());
        let prism = Ctl::new(stubs::prism::initial());
        let all = [
            ("prism (E1, E5)", stubs::prism::router(prism.clone())),
            (
                "pds",
                stubs::pds::router_with_prism(Ctl::new(stubs::pds::initial()), Some(prism)),
            ),
            ("plc", stubs::plc::router(Ctl::new(stubs::plc::initial()))),
            (
                "relay one",
                stubs::relay::router(Ctl::new(stubs::relay::initial())),
            ),
            (
                "relay two",
                stubs::relay::router(Ctl::new(stubs::relay::initial())),
            ),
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
        for (i, (name, app)) in (0u16..).zip(all) {
            let (addr, task) = stubs::spawn(app, at(i)).await;
            println!("{name}: http://{addr} (control: /_stub/state, /_stub/log)");
            tasks.push(task);
        }
        tasks.push(tokio::spawn(stubs::labels::run(labels)));
        let _ = tokio::signal::ctrl_c().await;
        for t in tasks {
            t.abort();
        }
        ExitCode::SUCCESS
    })
}
