//! The TLS media source: its certificate, its 16-byte records and
//! its ALPN offer, seen from a plain rustls client.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use super::{RECORD_BYTES, TestTls, spawn};
use crate::stubs::{Ctl, media};

const KEY: &str = "did:plc:tlsstubzaaaaaaaaaaaaaaaa/bafytlsblob";
const PATH: &str = "/did:plc:tlsstubzaaaaaaaaaaaaaaaa/bafytlsblob";

/// Every byte read from the socket, kept.
struct Tee {
    inner: TcpStream,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Tee {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            self.seen
                .lock()
                .unwrap()
                .extend_from_slice(&buf.filled()[before..]);
        }
        r
    }
}

impl AsyncWrite for Tee {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn blob() -> Vec<u8> {
    (0..4096u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect()
}

/// A client trusting only `tls`'s CA, offering `alpn`.
fn client(tls: &TestTls, alpn: &[&[u8]]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(tls.ca_der().to_vec()))
        .unwrap();
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    c.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(c))
}

async fn stub(tls: &TestTls) -> (std::net::SocketAddr, Ctl) {
    let ctl = Ctl::new(media::initial());
    ctl.update(|s| {
        s["blobs"][KEY] = json!(STANDARD.encode(blob()));
        s["blobCtl"][KEY] = json!({"contentLength": true});
    });
    let (addr, _task) = spawn(
        media::router(ctl.clone()),
        "127.0.0.1:0".parse().unwrap(),
        tls,
        RECORD_BYTES,
        ctl.clone(),
    )
    .await;
    (addr, ctl)
}

fn header_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

#[tokio::test]
async fn every_record_after_the_handshake_carries_at_most_16_bytes() {
    let tls = TestTls::generate();
    let (addr, ctl) = stub(&tls).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tee = Tee {
        inner: TcpStream::connect(addr).await.unwrap(),
        seen: seen.clone(),
    };
    let name = ServerName::IpAddress(addr.ip().into());
    let mut s = client(&tls, &[b"http/1.1"])
        .connect(name, tee)
        .await
        .unwrap();
    assert_eq!(s.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    let handshake = seen.lock().unwrap().len();

    s.write_all(format!("GET {PATH} HTTP/1.1\r\nhost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "the stub ended the response early");
        out.extend_from_slice(&buf[..n]);
        if header_end(&out).is_some_and(|h| out.len() >= h + 4096) {
            break;
        }
    }
    let h = header_end(&out).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 200"), "{:?}", &out[..h]);
    assert_eq!(&out[h..], &blob()[..]);

    // The wire after the handshake: application-data records only, none
    // longer than 16 plaintext bytes (TLS 1.3 adds a type byte and a 16-byte
    // tag), and one at least per 16 bytes of the response.
    let raw = seen.lock().unwrap().clone();
    let mut i = handshake;
    let mut records = 0usize;
    while i + 5 <= raw.len() {
        let (ty, len) = (
            raw[i],
            usize::from(u16::from_be_bytes([raw[i + 3], raw[i + 4]])),
        );
        assert_eq!(ty, 23, "record {records} is not application data");
        assert!(len <= RECORD_BYTES + 17, "record {records} is {len} bytes");
        records += 1;
        i += 5 + len;
    }
    assert!(
        records >= out.len() / RECORD_BYTES,
        "{records} records for {} bytes",
        out.len()
    );

    let log = ctl.log();
    let entry = log.iter().find(|e| e["path"] == PATH).unwrap();
    assert_eq!(entry["tls"], true);
    assert_eq!(entry["alpn"], "http/1.1");
    assert_eq!(entry["status"], 200);
}

#[tokio::test]
async fn the_stub_offers_h2_and_logs_and_closes_a_connection_that_takes_it() {
    let tls = TestTls::generate();
    let (addr, ctl) = stub(&tls).await;
    let name = ServerName::IpAddress(addr.ip().into());
    let mut s = client(&tls, &[b"h2", b"http/1.1"])
        .connect(name, TcpStream::connect(addr).await.unwrap())
        .await
        .unwrap();
    assert_eq!(s.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let mut b = [0u8; 16];
    let r = tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut b))
        .await
        .expect("the stub closes the connection");
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
    let log = ctl.log();
    assert!(
        log.iter()
            .any(|e| e["alpn"] == "h2" && e["tls"] == true && e["refused"].is_string()),
        "{log:?}"
    );
    assert!(!log.iter().any(|e| e["path"] == PATH));
}

#[tokio::test]
async fn the_leaf_verifies_for_loopback_only() {
    let tls = TestTls::generate();
    let (addr, _ctl) = stub(&tls).await;
    for ok in [
        ServerName::IpAddress(addr.ip().into()),
        ServerName::try_from("localhost").unwrap(),
    ] {
        client(&tls, &[b"http/1.1"])
            .connect(ok.clone(), TcpStream::connect(addr).await.unwrap())
            .await
            .unwrap_or_else(|e| panic!("{ok:?}: {e}"));
    }
    let other = ServerName::try_from("media.example").unwrap();
    assert!(
        client(&tls, &[b"http/1.1"])
            .connect(other, TcpStream::connect(addr).await.unwrap())
            .await
            .is_err()
    );
    // Another run's CA does not verify this run's leaf.
    let stranger = TestTls::generate();
    assert!(
        client(&stranger, &[b"http/1.1"])
            .connect(
                ServerName::IpAddress(addr.ip().into()),
                TcpStream::connect(addr).await.unwrap()
            )
            .await
            .is_err()
    );
}

#[test]
fn the_ca_pem_is_one_certificate_a_root_store_takes() {
    use rustls::pki_types::pem::PemObject;
    let tls = TestTls::generate();
    let pem = tls.ca_pem();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].as_ref(), tls.ca_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certs[0].clone()).unwrap();
}
