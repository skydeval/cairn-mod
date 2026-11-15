//! The TLS media source: the [`super::media`] stub served over TLS,
//! for the "tiny chunks" case and the backpressure repeat "with
//! a stub that offers HTTP/2 by ALPN".
//!
//! - **Certificate.** Each run makes a fresh test CA and a leaf for
//!   `127.0.0.1`, `::1` and `localhost` ([`TestTls`]), P-256 keys, valid
//!   from an hour ago for 30 days. Only the CA's certificate leaves the
//!   process (`cairn stubs` writes it to `--tls-ca-out`); `cairn serve`
//!   trusts it for media fetches through `[dev] media_root_ca` in a `stubs`
//!   build only ([`crate::clients::stub_origins`]).
//! - **Records.** Every write after the handshake is cut into TLS records
//!   of at most `record_bytes` plaintext bytes (16 by default), each flushed
//!   to the socket on its own, with `TCP_NODELAY` set ([`Records`]). Pacing
//!   and Range are the media stub's own ([`super::blob`]).
//! - **ALPN.** The stub offers `h2` and `http/1.1`, in that order, so a
//!   client that offers `h2` gets it. The stub speaks HTTP/1.1 only: a
//!   connection that negotiated `h2` is logged (`{"tls": true, "alpn":
//!   "h2", "refused": …}`) and closed. Each request's log entry carries
//!   `tls: true` and the connection's `alpn`, so a run reads off which
//!   protocol cairn's media client chose.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Router;
use axum::extract::connect_info::Connected;
use axum::serve::{IncomingStream, Listener};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::server::TlsStream;

use super::Ctl;

/// The default plaintext bytes per TLS record ("tiny chunks").
pub const RECORD_BYTES: usize = 16;

/// How long a TLS handshake may take.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// A run's test CA and the stub's leaf certificate and key.
pub struct TestTls {
    ca_der: Vec<u8>,
    leaf_der: Vec<u8>,
    key_der: Vec<u8>,
}

impl std::fmt::Debug for TestTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestTls").finish_non_exhaustive()
    }
}

impl TestTls {
    /// A fresh CA and a leaf it signed.
    ///
    /// # Panics
    ///
    /// The key cannot be encoded (a broken build).
    pub fn generate() -> Self {
        Self::generate_for(&[])
    }

    /// A fresh CA and a leaf it signed that also names each DNS name in
    /// `names` (the hosts the stubs serve over https by name).
    ///
    /// # Panics
    ///
    /// The key cannot be encoded (a broken build).
    pub fn generate_for(names: &[String]) -> Self {
        let ca_key = random_key();
        let leaf_key = random_key();
        let ca_name = name("cairn stub test CA");
        let ca_der = certificate(
            &ca_key,
            &ca_name,
            &ca_key,
            &ca_name,
            &[
                extension(OID_BASIC_CONSTRAINTS, true, &seq(&[&[0x01, 0x01, 0xff]])),
                // keyCertSign and cRLSign.
                extension(OID_KEY_USAGE, true, &[0x03, 0x02, 0x01, 0x06]),
            ],
        );
        let mut alt = vec![
            tlv(0x87, &Ipv4Addr::LOCALHOST.octets()),
            tlv(0x87, &Ipv6Addr::LOCALHOST.octets()),
            tlv(0x82, b"localhost"),
        ];
        alt.extend(names.iter().map(|n| tlv(0x82, n.as_bytes())));
        let alt: Vec<&[u8]> = alt.iter().map(Vec::as_slice).collect();
        let san = seq(&alt);
        let leaf_der = certificate(
            &leaf_key,
            &name("cairn stub media source"),
            &ca_key,
            &ca_name,
            &[
                extension(OID_BASIC_CONSTRAINTS, false, &seq(&[])),
                // digitalSignature.
                extension(OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]),
                extension(OID_EXT_KEY_USAGE, false, &seq(&[OID_SERVER_AUTH])),
                extension(OID_SUBJECT_ALT_NAME, false, &san),
            ],
        );
        let key_der = leaf_key
            .to_pkcs8_der()
            .expect("a P-256 key encodes as PKCS#8")
            .as_bytes()
            .to_vec();
        Self {
            ca_der,
            leaf_der,
            key_der,
        }
    }

    /// The CA certificate, DER.
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    /// The CA certificate, PEM (what `[dev] media_root_ca` names).
    pub fn ca_pem(&self) -> String {
        let b64 = STANDARD.encode(&self.ca_der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(&String::from_utf8_lossy(line));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    /// The server config: the leaf and CA as the chain, ALPN `h2` then
    /// `http/1.1`, no session tickets (so every record after the handshake
    /// is the HTTP exchange's).
    ///
    /// # Panics
    ///
    /// The generated certificate or key is refused (a broken build).
    pub fn server_config(&self) -> rustls::ServerConfig {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut c = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring supports the default protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from(self.leaf_der.clone()),
                    CertificateDer::from(self.ca_der.clone()),
                ],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone())),
            )
            .expect("the generated certificate and key");
        c.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        c.send_tls13_tickets = 0;
        c
    }
}

fn random_key() -> SigningKey {
    loop {
        let b = proto_blue::crypto::random_bytes(32);
        if let Ok(k) = SigningKey::from_slice(&b) {
            return k;
        }
    }
}

// DER, as much of it as two certificates need.

const OID_ECDSA_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0f];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
const OID_EXT_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap_or(0));
    } else {
        let bytes = n.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | u8::try_from(bytes.len() - skip).unwrap_or(0));
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// A positive INTEGER from big-endian bytes.
fn uint(bytes: &[u8]) -> Vec<u8> {
    let skip = bytes
        .iter()
        .take_while(|b| **b == 0)
        .count()
        .min(bytes.len().saturating_sub(1));
    let mut v = Vec::new();
    if bytes[skip] & 0x80 != 0 {
        v.push(0);
    }
    v.extend_from_slice(&bytes[skip..]);
    tlv(0x02, &v)
}

fn name(cn: &str) -> Vec<u8> {
    let atv = seq(&[OID_COMMON_NAME, &tlv(0x0c, cn.as_bytes())]);
    seq(&[&tlv(0x31, &atv)])
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let octets = tlv(0x04, value);
    if critical {
        seq(&[oid, &[0x01, 0x01, 0xff], &octets])
    } else {
        seq(&[oid, &octets])
    }
}

fn utc_time(t: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    tlv(0x17, t.format("%y%m%d%H%M%SZ").to_string().as_bytes())
}

/// An X.509 v3 certificate for `key`'s public key, named `subject`, signed
/// by `issuer_key` as `issuer`.
fn certificate(
    key: &SigningKey,
    subject: &[u8],
    issuer_key: &SigningKey,
    issuer: &[u8],
    extensions: &[Vec<u8>],
) -> Vec<u8> {
    let mut serial = proto_blue::crypto::random_bytes(16);
    serial[0] = (serial[0] & 0x7f) | 0x40;
    let now = chrono::Utc::now();
    let validity = seq(&[
        &utc_time(now - chrono::TimeDelta::hours(1)),
        &utc_time(now + chrono::TimeDelta::days(30)),
    ]);
    let spki = key
        .verifying_key()
        .to_public_key_der()
        .expect("a P-256 key encodes as SPKI");
    let algorithm = seq(&[OID_ECDSA_SHA256]);
    let exts: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
    let tbs = seq(&[
        &[0xa0, 0x03, 0x02, 0x01, 0x02],
        &uint(&serial),
        &algorithm,
        issuer,
        &validity,
        subject,
        spki.as_bytes(),
        &tlv(0xa3, &seq(&exts)),
    ]);
    let sig: Signature = issuer_key.sign(&tbs);
    let (r, s) = sig.split_bytes();
    let sig_der = seq(&[&uint(&r), &uint(&s)]);
    let mut bits = vec![0u8];
    bits.extend_from_slice(&sig_der);
    seq(&[&tbs, &algorithm, &tlv(0x03, &bits)])
}

/// A connection's write side, cut into TLS records of at most `max`
/// plaintext bytes, each flushed to the socket on its own.
pub struct Records<S> {
    inner: S,
    max: usize,
    unflushed: bool,
}

impl<S> Records<S> {
    /// `inner`, written `max` bytes at a time (at least 1).
    pub fn new(inner: S, max: usize) -> Self {
        Self {
            inner,
            max: max.max(1),
            unflushed: false,
        }
    }

    /// The wrapped stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Records<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Records<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        if this.unflushed {
            ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
            this.unflushed = false;
        }
        let take = buf.len().min(this.max);
        let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &buf[..take]))?;
        this.unflushed = true;
        if let Poll::Ready(r) = Pin::new(&mut this.inner).poll_flush(cx) {
            r?;
            this.unflushed = false;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.unflushed = false;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A TLS connection's peer and the protocol ALPN chose.
#[derive(Debug, Clone)]
pub struct TlsPeer {
    /// The peer's address.
    pub addr: SocketAddr,
    /// The negotiated ALPN protocol, if any.
    pub alpn: Option<String>,
}

impl Connected<IncomingStream<'_, TlsListener>> for TlsPeer {
    fn connect_info(stream: IncomingStream<'_, TlsListener>) -> Self {
        stream.remote_addr().clone()
    }
}

/// The handshaken connections, for `axum::serve`.
pub struct TlsListener {
    rx: mpsc::Receiver<(Records<TlsStream<TcpStream>>, TlsPeer)>,
    local: SocketAddr,
}

impl std::fmt::Debug for TlsListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsListener")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl Listener for TlsListener {
    type Io = Records<TlsStream<TcpStream>>;
    type Addr = TlsPeer;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(c) => c,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(TlsPeer {
            addr: self.local,
            alpn: None,
        })
    }
}

impl<S> std::fmt::Debug for Records<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Records")
            .field("max", &self.max)
            .finish_non_exhaustive()
    }
}

/// Aborts the accept loop when the server task ends or is aborted.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Serve `app` over TLS on `addr` (port 0 for any) with `tls`'s
/// certificate, writing records of at most `record_bytes` plaintext bytes;
/// a connection that negotiated `h2` is logged in `ctl` and closed. Returns
/// the bound address.
///
/// # Panics
///
/// The address cannot be bound.
pub async fn spawn(
    app: Router,
    addr: SocketAddr,
    tls: &TestTls,
    record_bytes: usize,
    ctl: Ctl,
) -> (SocketAddr, JoinHandle<()>) {
    let tcp = TcpListener::bind(addr).await.expect("bind a stub");
    let local = tcp.local_addr().expect("stub address");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls.server_config()));
    let (tx, rx) = mpsc::channel(64);
    let accept = tokio::spawn(async move {
        loop {
            let (sock, peer) = match tcp.accept().await {
                Ok(c) => c,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let (acceptor, tx, ctl) = (acceptor.clone(), tx.clone(), ctl.clone());
            tokio::spawn(async move {
                let _ = sock.set_nodelay(true);
                let Ok(Ok(stream)) = tokio::time::timeout(HANDSHAKE, acceptor.accept(sock)).await
                else {
                    return;
                };
                let alpn = stream
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .map(|p| String::from_utf8_lossy(p).into_owned());
                if alpn.as_deref() == Some("h2") {
                    ctl.note(json!({"tls": true, "alpn": "h2", "peer": peer.to_string(),
                                    "refused": "the stub speaks HTTP/1.1 only"}));
                    return;
                }
                let _ = tx
                    .send((
                        Records::new(stream, record_bytes),
                        TlsPeer { addr: peer, alpn },
                    ))
                    .await;
            });
        }
    });
    let listener = TlsListener { rx, local };
    let task = tokio::spawn(async move {
        let _guard = AbortOnDrop(accept);
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<TlsPeer>(),
        )
        .await;
    });
    (local, task)
}

/// The peer's ALPN as a request's log fields, when it came over TLS.
pub fn log_fields(ext: &axum::http::Extensions) -> Option<serde_json::Value> {
    let peer = ext.get::<axum::extract::ConnectInfo<TlsPeer>>()?;
    Some(json!({"tls": true, "alpn": peer.0.alpn}))
}

/// Whether `ip` is one the leaf certificate names.
pub fn names_ip(ip: IpAddr) -> bool {
    ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
}

#[cfg(test)]
mod tests;
