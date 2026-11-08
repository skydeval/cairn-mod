//! The image check's copy and send (
//! steps 2–4, "What the copy is", "Memory bound").
//!
//! - **Fetch.** The source's body is read to its end into a copy owned by
//!   this one response: each received chunk is copied into cairn-owned
//!   [`BLOCK`]-byte blocks and released at once, so the copy holds the
//!   bytes received rounded up to one block, whatever the chunk sizes, and
//!   keeps no HTTP client chunk. Nothing is reserved from a declared length.
//!   The cap is on bytes received: a `Content-Length` over
//!   `max_image_bytes` fails the source before any byte past the head is
//!   read; `max_image_bytes + 1` bytes received, or a byte past the
//!   `Content-Length`, fails it at that byte; a body short of its
//!   `Content-Length`, or a 30 s stall, fails it too. The copy is dropped on
//!   every failure. A client that goes away during the fetch ends it at
//!   once: the copy is dropped and the grant released, and the body may be
//!   read on as a drain ([`drain`]), hashing and keeping nothing, until the
//!   request's 120 s wait ("Finishing the check").
//! - **Check.** The SHA-256 is compared with the CID before anything, the
//!   status line included, is sent.
//! - **Send.** `200` with `Content-Length`, from a task that owns the copy
//!   and the request's [`ImageHold`] (its image-check slot and session
//!   share): it ends at the client's pace, at the client closing, or
//!   [`IMAGE_SEND`] after the status line, and the copy and the hold are
//!   dropped then, at once.
//!
//! The copy is never shared, cached, or written anywhere, and its bytes are
//! accounted in `cairn_media_image_bytes` block by block.

use std::time::Duration;

use axum::body::{Body, Bytes};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::fetch::{Failure, Msg, relay_body};
use super::limits::ImageHold;

/// One block of an image copy.
pub const BLOCK: usize = 64 * 1024;
/// An image response's copy must be taken by the client within this of its
/// status line.
pub const IMAGE_SEND: Duration = Duration::from_secs(120);

/// A checked or in-progress copy: cairn-owned blocks.
pub struct ImageCopy {
    blocks: Vec<Vec<u8>>,
    len: u64,
}

impl ImageCopy {
    fn new() -> Self {
        Self {
            blocks: Vec::new(),
            len: 0,
        }
    }

    /// The bytes held.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The blocks allocated (each [`BLOCK`] bytes of capacity).
    pub fn blocks(&self) -> usize {
        self.blocks.len()
    }

    fn push(&mut self, mut bytes: &[u8], hold: &mut ImageHold) {
        while !bytes.is_empty() {
            if self.blocks.last().is_none_or(|b| b.len() == BLOCK) {
                self.blocks.push(Vec::with_capacity(BLOCK));
                hold.add_bytes(BLOCK as u64);
            }
            let last = self.blocks.last_mut().expect("a block");
            let n = (BLOCK - last.len()).min(bytes.len());
            last.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            self.len += n as u64;
        }
    }

    /// The first `n` bytes (the copy's own head).
    pub fn head(&self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        for b in &self.blocks {
            let take = (n - out.len()).min(b.len());
            out.extend_from_slice(&b[..take]);
            if out.len() == n {
                break;
            }
        }
        out
    }
}

/// An image fetch's bounds.
#[derive(Debug, Clone, Copy)]
pub struct Bound {
    /// `max_image_bytes`, on bytes received.
    pub cap: u64,
    /// The source's `Content-Length`, which the body must match.
    pub expect: Option<u64>,
    /// The longest gap between two chunks.
    pub stall: Duration,
}

/// How an image fetch ended.
pub enum Fetched {
    /// The body was read to its end (or failed): the checked copy, or why
    /// the source failed.
    Checked(Result<ImageCopy, Failure>),
    /// The client went away during the fetch: the copy is dropped and its
    /// bytes cleared; the hash state is what a drain reads on from.
    Gone(DrainState),
}

/// What a drain of an image fetch carries on from: the hash of the bytes
/// received so far, and their count. No byte is kept.
pub struct DrainState {
    hasher: Sha256,
    received: u64,
}

/// How an image drain ended ("Finishing the check").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainEnd {
    /// The body ended and hashed to the CID: its size.
    Matched(u64),
    /// The body ended and did not hash to the CID (a proved mismatch).
    Mismatched,
    /// The source failed (a stall, the cap, a short or overlong body).
    Failed(Failure),
    /// The request's wait (or hard end) came before the end of the body.
    Incomplete,
}

/// Read `resp` to its end into a copy (its first bytes `head` already
/// read), hashing, under `bound`, and check it against `digest`. The bytes
/// are accounted on `hold`; a failure drops the copy and clears them.
///
/// `gone` resolves when the client has gone away. Between chunks it ends
/// the fetch at once: the copy is dropped, its bytes cleared, and the hash
/// state returned for a drain ([`drain`]).
pub async fn fetch(
    resp: &mut reqwest::Response,
    head: Vec<u8>,
    ended: bool,
    bound: Bound,
    digest: &[u8; 32],
    hold: &mut ImageHold,
    gone: impl std::future::Future<Output = ()>,
) -> Fetched {
    let Bound { cap, expect, stall } = bound;
    if expect.is_some_and(|n| n > cap) {
        return Fetched::Checked(Err(Failure::Cap));
    }
    let over = |n: u64| n > cap || expect.is_some_and(|e| n > e);
    let mut hasher = Sha256::new();
    let mut copy = ImageCopy::new();
    tokio::pin!(gone);
    let r = async {
        if over(head.len() as u64) {
            return Some(Err(Failure::Cap));
        }
        hasher.update(&head);
        copy.push(&head, hold);
        drop(head);
        if !ended {
            loop {
                let next =
                    tokio::time::timeout(stall, crate::clients::http::HttpClient::chunk(resp));
                let chunk = tokio::select! {
                    biased;
                    () = &mut gone => return None,
                    c = next => c,
                };
                let chunk = match chunk {
                    Err(_) | Ok(Err(_)) => return Some(Err(Failure::Unavailable)),
                    Ok(Ok(None)) => break,
                    Ok(Ok(Some(c))) => c,
                };
                if over(copy.len() + chunk.len() as u64) {
                    return Some(Err(if copy.len() + chunk.len() as u64 > cap {
                        Failure::Cap
                    } else {
                        Failure::Unavailable
                    }));
                }
                hasher.update(&chunk);
                copy.push(&chunk, hold);
            }
        }
        if expect.is_some_and(|n| copy.len() < n) {
            return Some(Err(Failure::Unavailable));
        }
        Some(Ok(()))
    }
    .await;
    match r {
        Some(Ok(())) => {
            let got: [u8; 32] = hasher.finalize().into();
            if &got == digest {
                Fetched::Checked(Ok(copy))
            } else {
                drop(copy);
                hold.clear_bytes();
                Fetched::Checked(Err(Failure::Mismatch))
            }
        }
        Some(Err(f)) => {
            drop(copy);
            hold.clear_bytes();
            Fetched::Checked(Err(f))
        }
        None => {
            let received = copy.len();
            drop(copy);
            hold.clear_bytes();
            Fetched::Gone(DrainState { hasher, received })
        }
    }
}

/// Read the rest of `resp` from `state`, hashing and keeping nothing, under
/// `bound` and until `deadline` (the request's 120 s wait, or its hard
/// end), and compare the whole body's hash with `digest`.
pub async fn drain(
    resp: &mut reqwest::Response,
    state: DrainState,
    bound: Bound,
    digest: &[u8; 32],
    deadline: Instant,
) -> DrainEnd {
    let Bound { cap, expect, stall } = bound;
    let DrainState {
        mut hasher,
        mut received,
    } = state;
    loop {
        let soft = Instant::now() + stall;
        let (until, hard) = if deadline <= soft {
            (deadline, true)
        } else {
            (soft, false)
        };
        let next =
            tokio::time::timeout_at(until, crate::clients::http::HttpClient::chunk(resp)).await;
        let chunk = match next {
            Err(_) if hard => return DrainEnd::Incomplete,
            Err(_) | Ok(Err(_)) => return DrainEnd::Failed(Failure::Unavailable),
            Ok(Ok(None)) => break,
            Ok(Ok(Some(c))) => c,
        };
        received += chunk.len() as u64;
        if received > cap {
            return DrainEnd::Failed(Failure::Cap);
        }
        if expect.is_some_and(|n| received > n) {
            return DrainEnd::Failed(Failure::Unavailable);
        }
        hasher.update(&chunk);
    }
    if expect.is_some_and(|n| received < n) {
        return DrainEnd::Failed(Failure::Unavailable);
    }
    let got: [u8; 32] = hasher.finalize().into();
    if &got == digest {
        DrainEnd::Matched(received)
    } else {
        DrainEnd::Mismatched
    }
}

/// The send: a body fed by a task that owns the copy and the hold, and
/// ends them by `deadline` at the latest.
pub fn send(copy: ImageCopy, hold: ImageHold, deadline: Instant) -> Body {
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let mut hold = hold;
        let mut copy = copy;
        let blocks = std::mem::take(&mut copy.blocks);
        for b in blocks {
            let sent = tokio::time::timeout_at(deadline, tx.send(Msg::Data(Bytes::from(b)))).await;
            if !matches!(sent, Ok(Ok(()))) {
                tracing::info!(event = "media_image_send_ended");
                hold.clear_bytes();
                return;
            }
        }
        let _ = tokio::time::timeout_at(deadline, tx.send(Msg::Done)).await;
        hold.clear_bytes();
    });
    relay_body(rx)
}
