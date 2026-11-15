//! The harness side of the Ozone sandbox (the `ozone-sandbox` feature):
//! what the `ozone_sandbox` tests use to reach the run driver
//! (`tests/ozone-sandbox/run.sh`), their fixtures and the run's
//! containers.
//!
//! The tests run in the harness container, which has no Docker socket and
//! no route off the run's internal networks. They reach the driver only
//! through its control socket, [`CTL_SOCKET`]: one connection, one JSON
//! request per line, each answered with one JSON line before the next is
//! read. The driver honours a closed set of verbs ([`Driver`]) and ends the
//! run on anything else.
//!
//! **Before any other verb** ([`session`], on its first call): the socket
//! must exist (a build with the feature run outside the driver fails here,
//! before any network call); an outside name must not resolve (the run's
//! networks are internal, and their DNS must not forward); and the gateway
//! check runs: a plain TCP connect to each network's gateway and the host
//! port the driver names must succeed (the positive control), the harness
//! reports `gateway open`, the driver adds its firewall rule, the same
//! connects must then time out (3 s), and the harness reports `gateway
//! closed`. The driver refuses every other verb until it has that report.
//!
//! **Fixtures** are read through [`fixture`], from the read-only `/ro`
//! mount the driver gives the harness, never through the build's
//! `CARGO_MANIFEST_DIR` (the build container's path).

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};

/// The driver's control socket in the harness.
pub const CTL_SOCKET: &str = "/ctl/sandbox.sock";
/// Where the fixture files are, read-only.
pub const FIXTURES: &str = "/ro/fixtures";
/// Where the harness may write (dumps, `columns.csv`, cairn's files).
pub const WORK: &str = "/work";

/// The run's container names, as the driver creates them.
pub mod host {
    /// The Ozone API.
    pub const OZONE_API: &str = "ozone-api";
    /// The Ozone daemon.
    pub const OZONE_DAEMON: &str = "ozone-daemon";
    /// The run's Ozone Postgres.
    pub const OZONE_PG: &str = "ozone-pg";
    /// The stubs container (`cairn stubs`).
    pub const STUBS: &str = "stubs";
    /// The harness's own test database.
    pub const HARNESS_PG: &str = "harness-pg";
    /// The stock Ozone UI.
    pub const OZONE_UI: &str = "ozone-ui";
    /// The `did:web` host the stubs container serves over https.
    pub const LABELER_WEB: &str = "labeler.sandbox.test";
}

/// The Ozone API's port.
pub const OZONE_PORT: u16 = 3000;
/// The stubs container's first port (`cairn stubs --base`).
pub const STUBS_BASE: u16 = 7100;

/// A fixture file: `path` below `tests/fixtures/ozone/`, as the driver
/// copied it to [`FIXTURES`].
///
/// # Panics
///
/// `path` is absolute or leaves the fixtures directory.
pub fn fixture(path: &str) -> PathBuf {
    fixture_in(Path::new(FIXTURES), path).unwrap_or_else(|| {
        panic!("a fixture path is relative and stays below tests/fixtures/ozone: {path}")
    })
}

/// [`fixture`] under another root: `None` for a path that is absolute or
/// leaves it.
fn fixture_in(root: &Path, path: &str) -> Option<PathBuf> {
    let rel = Path::new(path);
    let plain = !path.is_empty() && rel.components().all(|c| matches!(c, Component::Normal(_)));
    plain.then(|| root.join(rel))
}

/// The stubs container's URL for the stub at `offset` from its first port
/// (`cairn stubs`' order: 0 prism, 1 pds, 2 plc, …, 9 chat, 10 divert, 11
/// appview, 12 jetstream, 13 bunny, 14 cloudfront, 15 video).
pub fn stub_url(offset: u16) -> String {
    format!("http://{}:{}", host::STUBS, STUBS_BASE + offset)
}

/// The control channel to the run driver.
#[derive(Debug)]
pub struct Driver {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

impl Driver {
    fn connect() -> Self {
        assert!(
            Path::new(CTL_SOCKET).exists(),
            "{CTL_SOCKET} does not exist: the ozone_sandbox tests run only under \
             tests/ozone-sandbox/run.sh"
        );
        let writer = UnixStream::connect(CTL_SOCKET).expect("connect to the driver");
        let reader = BufReader::new(writer.try_clone().expect("clone the socket"));
        Self { reader, writer }
    }

    /// Send one request and read its answer.
    ///
    /// # Panics
    ///
    /// The driver refused it (which ends the run) or closed the channel.
    pub fn request(&mut self, req: &Value) -> Value {
        let mut line = req.to_string();
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .expect("write to the driver");
        let mut answer = String::new();
        let n = self
            .reader
            .read_line(&mut answer)
            .expect("read from the driver");
        assert!(n > 0, "the driver closed the channel after {req}");
        let v: Value = serde_json::from_str(&answer).expect("the driver answers JSON");
        assert_eq!(v["ok"], true, "the driver refused {req}: {v}");
        v
    }

    /// `start <target> <version> <env>`: answered once the container runs.
    pub fn start(&mut self, target: &str, version: &str, env: &[(&str, String)]) -> Value {
        let env: serde_json::Map<String, Value> = env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), Value::String(v.clone())))
            .collect();
        self.request(&json!({"verb": "start", "target": target, "version": version, "env": env}))
    }

    /// `stop <target>`: answered once the container is gone.
    pub fn stop(&mut self, target: &str) -> Value {
        self.request(&json!({"verb": "stop", "target": target}))
    }

    /// `reset`: every started container removed and a fresh Ozone
    /// Postgres.
    pub fn reset(&mut self) -> Value {
        self.request(&json!({"verb": "reset"}))
    }

    /// `migrate <name>` (`schema` mode): answered with the migrator's exit
    /// code once it has exited.
    pub fn migrate(&mut self, name: &str) -> Value {
        self.request(&json!({"verb": "migrate", "name": name}))
    }

    /// `status`: each target's container state and the last name migrated.
    pub fn status(&mut self) -> Value {
        self.request(&json!({"verb": "status"}))
    }

    fn gateway(&mut self, state: &str) -> Value {
        self.request(&json!({"verb": "gateway", "state": state}))
    }
}

static DRIVER: Mutex<Option<Driver>> = Mutex::new(None);

/// The run's driver, after the checks every run makes first (module docs).
/// The tests run one at a time (`--test-threads 1`), so the guard is held
/// by one test.
///
/// # Panics
///
/// No driver, an outside name that resolves, or a failed gateway check.
pub fn session() -> MutexGuard<'static, Option<Driver>> {
    let mut guard = DRIVER.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.is_none() {
        let mut d = Driver::connect();
        check_dns();
        check_gateways(&mut d);
        *guard = Some(d);
    }
    guard
}

/// The gateways and the host port to probe, from `CAIRN_SANDBOX_GATEWAYS`
/// (`<gateway>:<port>` entries, comma-separated, one per network the
/// harness is attached to).
fn gateways() -> Vec<SocketAddr> {
    let text = std::env::var("CAIRN_SANDBOX_GATEWAYS").expect("CAIRN_SANDBOX_GATEWAYS");
    let list: Vec<SocketAddr> = text
        .split(',')
        .map(|e| e.trim().parse().expect("a gateway is address:port"))
        .collect();
    assert!(!list.is_empty(), "no gateway named");
    list
}

/// An outside name must not resolve inside the run.
fn check_dns() {
    let resolved = ("example.com", 443).to_socket_addrs();
    assert!(
        resolved.is_err() || resolved.is_ok_and(|mut a| a.next().is_none()),
        "an outside name resolved inside the run"
    );
}

fn check_gateways(d: &mut Driver) {
    let list = gateways();
    for gw in &list {
        TcpStream::connect_timeout(gw, Duration::from_secs(3))
            .unwrap_or_else(|e| panic!("the positive control to {gw} failed: {e}"));
    }
    d.gateway("open");
    for gw in &list {
        match TcpStream::connect_timeout(gw, Duration::from_secs(3)) {
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
            Ok(_) => panic!("{gw} still connects with the firewall rule in place"),
            Err(e) => panic!("{gw} answered ({e}): the packet reached the host"),
        }
    }
    d.gateway("closed");
}

/// Wait until `url` answers anything below 500, polling every 500 ms.
///
/// # Panics
///
/// It has not within `limit`.
pub async fn wait_http(url: &str, limit: Duration) {
    let client = reqwest::Client::new();
    let start = std::time::Instant::now();
    loop {
        if let Ok(r) = client.get(url).send().await
            && r.status().as_u16() < 500
        {
            return;
        }
        assert!(start.elapsed() < limit, "{url} did not answer in {limit:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fixture_path_stays_below_the_fixtures_root() {
        let root = Path::new("/ro/fixtures");
        assert_eq!(
            fixture_in(root, "latest/dump.sql").as_deref(),
            Some(Path::new("/ro/fixtures/latest/dump.sql"))
        );
        for bad in ["/etc/passwd", "../IMAGES", "latest/../../x", ""] {
            assert!(fixture_in(root, bad).is_none(), "{bad}");
        }
    }
}
