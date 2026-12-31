//! Failure memory, the media bounds, drains, the `subject_blob` facts and
//! the worker's blob check.

use std::sync::Arc;
use std::time::Duration;

use proto_blue::lex_data::LexValue;
use serde_json::json;
use sqlx::PgPool;
use url::Url;

use super::facts::{self, Row, clear_refs, refusal_from_row};
use super::fetch::{Bounds, FAILURE_HEADER, TAIL};
use super::fetch_tests::{
    Behaviour, DID, Got, Stub, assert_same, cid_of, config, counts_when, fetch, fetcher, front,
    stub, until, video,
};
use super::kind::tests::png;
use super::limits::Limits;
use crate::model::cid::BlobCid;
use crate::model::record::value_from_json;
use crate::testing::log_capture::Capture;

async fn row(pool: &PgPool, cid: &BlobCid) -> Option<Row> {
    facts::row(pool, DID, cid).await.unwrap()
}

/// The row once `ok` holds for it (facts are written off the request's
/// path, so a response's end does not mean its row is there yet).
async fn row_when(pool: &PgPool, cid: &BlobCid, what: &str, ok: impl Fn(&Row) -> bool) -> Row {
    until(what, async || match row(pool, cid).await {
        Some(r) if ok(&r) => Ok(r),
        other => Err(other),
    })
    .await
}

/// A wait before a check that nothing was written: it can only miss a
/// late write, never fail a correct run.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(150)).await;
}

/// GET with extra query pairs.
async fn get(
    addr: std::net::SocketAddr,
    cid: &BlobCid,
    extra: &[(&str, &str)],
    range: Option<&str>,
) -> Got {
    let mut url = Url::parse(&format!("http://{addr}/")).unwrap();
    url.query_pairs_mut().append_pair("cid", &cid.canonical());
    for (k, v) in extra {
        url.query_pairs_mut().append_pair(k, v);
    }
    let mut r = reqwest::Client::new().get(url);
    if let Some(range) = range {
        r = r.header("range", range);
    }
    let mut resp = r.send().await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let mut body = Vec::new();
    let mut broken = false;
    loop {
        match resp.chunk().await {
            Ok(Some(c)) => body.extend_from_slice(&c),
            Ok(None) => break,
            Err(_) => {
                broken = true;
                break;
            }
        }
    }
    Got {
        status,
        headers,
        body,
        broken,
        first_byte: None,
        last_byte: None,
    }
}

#[crate::testing::cairn_test]
async fn a_failing_source_is_fetched_once_in_60_s(pool: PgPool) {
    let s = stub(Behaviour {
        status: Some(503),
        ..Behaviour::serving(Vec::new())
    })
    .await;
    let addr = front(Arc::new(fetcher(
        &pool,
        config(&[&s]),
        &[],
        Bounds::default(),
    )))
    .await;
    let c = cid_of(b"whatever");
    for _ in 0..5 {
        let g = fetch(addr, &c, None, None).await;
        assert_eq!(g.status, 502);
        assert_eq!(g.headers[FAILURE_HEADER], "unavailable");
    }
    assert_eq!(s.ranges().len(), 1, "remembered, not re-fetched");
}

#[crate::testing::cairn_test]
async fn busy_is_never_remembered(pool: PgPool) {
    let v = video(512 * 1024);
    let slow = stub(Behaviour {
        chunk: 16 * 1024,
        delay: Duration::from_millis(50),
        ..Behaviour::serving(v.clone())
    })
    .await;
    let mut cfg = config(&[&slow]);
    cfg.max_concurrent_streams = 1;
    cfg.max_concurrent_image_checks = 1;
    let bounds = Bounds {
        start_limit: Duration::from_millis(300),
        ..Bounds::default()
    };
    let f = fetcher(&pool, cfg, &[], bounds);
    let limits = f.limits().clone();
    let addr = front(Arc::new(f)).await;
    let cv = cid_of(&v);
    let first = cv.clone();
    let playing = tokio::spawn(async move { fetch(addr, &first, None, None).await });
    // The first request holds the one stream slot and is reading (its body
    // takes 1.6 s at the stub's pace).
    until("the first request streaming", async || {
        let n = limits.counts();
        if n.streams == 1 && slow.ranges().len() == 1 {
            Ok(())
        } else {
            Err(n)
        }
    })
    .await;
    // The one stream is held: a second request is "busy" after the start
    // limit, never a source failure.
    let g = fetch(addr, &cv, None, None).await;
    assert_eq!(g.status, 503);
    assert!(g.headers.contains_key("retry-after"));
    assert!(g.body.is_empty());
    assert_eq!(slow.ranges().len(), 1, "the busy request fetched nothing");
    assert_eq!(playing.await.unwrap().status, 200);
    counts_when(&limits, "the stream slot released", |n| n.streams == 0).await;
    // The slot is free: the next request fetches (no failure was kept).
    let g = fetch(addr, &cv, None, None).await;
    assert_eq!(g.status, 200);
    assert_same(&g.body, &v);
    assert_eq!(slow.ranges().len(), 2);
}

#[crate::testing::cairn_test]
async fn a_proved_mismatch_skips_the_source_and_aborts_its_partials(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    let v = video(8 * 1024 * 1024);
    let c = cid_of(&v);
    let mut wrong = v.clone();
    wrong[8_000_000] ^= 1;
    let bad = stub(Behaviour {
        chunk: 64 * 1024,
        delay: Duration::from_millis(5),
        ..Behaviour::serving(wrong)
    })
    .await;
    let good = stub(Behaviour::serving(v.clone())).await;
    let f = fetcher(&pool, config(&[&bad, &good]), &[], Bounds::default());
    let memory = f.memory().clone();
    let addr = front(Arc::new(f)).await;
    // A partial from the bad source, paused by its client, still running
    // when the proof is made: it reads its first bytes, says so, and reads
    // on only once the whole request has ended.
    let c2 = c.clone();
    let (reading, is_reading) = tokio::sync::oneshot::channel();
    let (go_on, may_go_on) = tokio::sync::oneshot::channel::<()>();
    let partial = tokio::spawn(async move {
        let mut url = Url::parse(&format!("http://{addr}/")).unwrap();
        url.query_pairs_mut().append_pair("cid", &c2.canonical());
        let mut r = reqwest::Client::new()
            .get(url)
            .header("range", "bytes=100000-")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 206);
        let _ = r.chunk().await;
        let _ = reading.send(());
        let _ = may_go_on.await;
        loop {
            match r.chunk().await {
                Ok(Some(_)) => {}
                Ok(None) => return false,
                Err(_) => return true,
            }
        }
    });
    is_reading.await.unwrap();
    let whole = fetch(addr, &c, None, None).await;
    assert!(whole.broken, "the mismatch is aborted");
    let _ = go_on.send(());
    assert!(
        partial.await.unwrap(),
        "the running partial was aborted at the proof"
    );
    assert!(cap.text().contains("blob_cid_mismatch"));
    // The next request, whole or partial, skips the bad source.
    let before = bad.ranges().len();
    let g = fetch(addr, &c, None, None).await;
    assert_same(&g.body, &v);
    let g = fetch(addr, &c, None, Some("bytes=100-")).await;
    assert_eq!(g.status, 206);
    assert_eq!(
        bad.ranges().len(),
        before,
        "the bad source saw nothing more"
    );
    assert!(memory.failed(&(DID.to_owned(), c, 1)).is_some());
}

#[crate::testing::cairn_test]
async fn a_token_response_ends_at_its_rows_hour(pool: PgPool) {
    let v = video(1024 * 1024);
    let s = stub(Behaviour {
        chunk: 32 * 1024,
        delay: Duration::from_millis(50),
        ..Behaviour::serving(v.clone())
    })
    .await;
    let addr = front(Arc::new(fetcher(
        &pool,
        config(&[&s]),
        &[],
        Bounds::default(),
    )))
    .await;
    let started = tokio::time::Instant::now();
    let g = get(addr, &cid_of(&v), &[("hard_ms", "700")], None).await;
    assert_eq!(g.status, 200);
    assert!(g.broken, "ended, aborted, at the hour");
    let took = started.elapsed();
    assert!(took < Duration::from_millis(1500), "{took:?}");
    // An image still fetching when the hour comes: nothing is sent.
    let p = png(1024 * 1024);
    let s = stub(Behaviour {
        chunk: 32 * 1024,
        delay: Duration::from_millis(50),
        ..Behaviour::serving(p.clone())
    })
    .await;
    let f = fetcher(&pool, config(&[&s]), &[], Bounds::default());
    let limits = f.limits().clone();
    let addr = front(Arc::new(f)).await;
    let g = get(
        addr,
        &cid_of(&p),
        &[("hard_ms", "500"), ("mime", "image/png")],
        None,
    )
    .await;
    assert!(g.status >= 400 && g.body.is_empty());
    counts_when(&limits, "the image grant and copy released", |n| {
        (n.image_checks, n.image_bytes) == (0, 0)
    })
    .await;
}

#[crate::testing::cairn_test]
async fn a_paused_video_drains_and_the_drain_proves_the_mismatch(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    let v = video(2 * 1024 * 1024);
    let c = cid_of(&v);
    let mut wrong = v.clone();
    wrong[1_900_000] ^= 1;
    let s = stub(Behaviour {
        chunk: 64 * 1024,
        delay: Duration::from_millis(20),
        ..Behaviour::serving(wrong)
    })
    .await;
    let f = fetcher(&pool, config(&[&s]), &[], Bounds::default());
    let (limits, memory) = (f.limits().clone(), f.memory().clone());
    let addr = front(Arc::new(f)).await;
    // The client reads a little and goes away (a seek, a closed tab).
    let mut url = Url::parse(&format!("http://{addr}/")).unwrap();
    url.query_pairs_mut().append_pair("cid", &c.canonical());
    let mut resp = reqwest::get(url).await.unwrap();
    let _ = resp.chunk().await;
    drop(resp);
    // A drain, holding no stream slot (a slot kept until the drain ends
    // would never show this: both go to 0 together).
    counts_when(&limits, "a drain holding no stream slot", |n| {
        (n.drains, n.streams) == (1, 0)
    })
    .await;
    // It reads on to the end, sending nothing, and proves the mismatch.
    counts_when(&limits, "the drain ended", |n| n.drains == 0).await;
    row_when(&pool, &c, "the mismatch recorded", |r| {
        r.last_failure.as_deref() == Some("cid_mismatch")
    })
    .await;
    assert!(cap.text().contains("blob_cid_mismatch"), "{}", cap.text());
    assert_eq!(
        memory.failed(&(DID.to_owned(), c.clone(), 1)),
        Some(super::fetch::Failure::Mismatch)
    );
}

#[crate::testing::cairn_test]
async fn the_write_progress_bound_ends_the_client_body_at_once_while_the_drain_reads_on(
    pool: PgPool,
) {
    // A source slow enough that its drain outlasts the client by seconds,
    // and a body far larger than the loopback socket buffers.
    let v = video(48 * 1024 * 1024);
    let c = cid_of(&v);
    let s = stub(Behaviour {
        chunk: 64 * 1024,
        delay: Duration::from_millis(10),
        ..Behaviour::serving(v.clone())
    })
    .await;
    let bounds = Bounds {
        write_progress: Duration::from_secs(1),
        ..Bounds::default()
    };
    let f = fetcher(&pool, config(&[&s]), &[], bounds);
    let limits = f.limits().clone();
    let addr = front(Arc::new(f)).await;
    let mut url = Url::parse(&format!("http://{addr}/")).unwrap();
    url.query_pairs_mut().append_pair("cid", &c.canonical());
    let mut resp = reqwest::get(url).await.unwrap();
    assert_eq!(resp.status(), 200);
    let mut got = resp.chunk().await.unwrap().unwrap().len();
    // The client pauses, keeping the connection open, until the bound ends
    // the response and its upstream goes on as a drain.
    let paused = tokio::time::Instant::now();
    while limits.counts().drains == 0 {
        assert!(
            paused.elapsed() < Duration::from_secs(20),
            "no drain started"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let ended = tokio::time::Instant::now();
    // It reads on: what was queued, then an error (never a clean end),
    // without waiting for the drain.
    let broken = loop {
        match tokio::time::timeout(Duration::from_secs(30), resp.chunk()).await {
            Err(_) => panic!("the client body hung after the bound"),
            Ok(Ok(Some(b))) => got += b.len(),
            Ok(Ok(None)) => break false,
            Ok(Err(_)) => break true,
        }
    };
    let took = ended.elapsed();
    assert!(broken, "a transfer error, never a clean end");
    assert!(got < v.len(), "a short body: {got}");
    assert!(took < Duration::from_secs(3), "{took:?} after the bound");
    assert_eq!(
        limits.counts().drains,
        1,
        "the client's body ended while the drain still reads"
    );
    // The drain reads to the end and releases its slot.
    let wait = tokio::time::Instant::now();
    while limits.counts().drains != 0 {
        assert!(wait.elapsed() < Duration::from_secs(30), "the drain hung");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A video of which nothing is sent before its end (all of it is withheld),
/// from a source that takes 3 s for it.
async fn withheld_video() -> (super::fetch_tests::Stub, BlobCid) {
    let v = video(60_000);
    assert!(v.len() < TAIL);
    let c = cid_of(&v);
    let s = stub(Behaviour {
        chunk: 4096,
        delay: Duration::from_millis(200),
        ..Behaviour::serving(v)
    })
    .await;
    (s, c)
}

/// A client that leaves before any byte was sent to it is noticed while the
/// source is still sending: its stream slot is free at once.
#[crate::testing::cairn_test]
async fn a_client_that_leaves_before_the_first_byte_frees_its_stream(pool: PgPool) {
    let (s, c) = withheld_video().await;
    let f = fetcher(&pool, config(&[&s]), &[], Bounds::default());
    let limits = f.limits().clone();
    let addr = front(Arc::new(f)).await;
    let mut url = Url::parse(&format!("http://{addr}/")).unwrap();
    url.query_pairs_mut().append_pair("cid", &c.canonical());
    let resp = reqwest::get(url).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(limits.counts().streams, 1);
    drop(resp);
    // The drain is still reading: both would go to 0 together at the end.
    counts_when(&limits, "a drain holding no stream slot", |n| {
        (n.drains, n.streams) == (1, 0)
    })
    .await;
    counts_when(&limits, "the drain ended", |n| n.drains == 0).await;
}

/// A public response has its hard end from its start, so a source that is
/// too slow for a first byte to be sent holds nothing past it.
#[crate::testing::cairn_test]
async fn a_public_response_ends_at_its_hard_end_with_no_byte_sent(pool: PgPool) {
    let (s, c) = withheld_video().await;
    let bounds = Bounds {
        public_end: Duration::from_millis(500),
        ..Bounds::default()
    };
    let f = fetcher(&pool, config(&[&s]), &[], bounds);
    let limits = f.limits().clone();
    let addr = front(Arc::new(f)).await;
    let g = fetch(addr, &c, None, None).await;
    assert_eq!(g.status, 200);
    assert!(g.broken && g.body.is_empty(), "ended, nothing sent");
    counts_when(&limits, "the stream slot released", |n| {
        (n.streams, n.drains) == (0, 0)
    })
    .await;
}

/// Start an image request and close it mid-fetch, once it holds its grant
/// and part of its copy.
async fn close_mid_fetch(addr: std::net::SocketAddr, c: &BlobCid, limits: &Limits) {
    let c2 = c.clone();
    let req = tokio::spawn(async move { fetch(addr, &c2, Some("image/png"), None).await });
    counts_when(limits, "fetching under its grant, a copy held", |n| {
        n.image_checks == 1 && n.image_bytes > 0
    })
    .await;
    req.abort();
    let _ = req.await;
}

#[crate::testing::cairn_test]
async fn an_image_client_that_closes_mid_fetch_releases_at_once_and_drains(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    let p = png(1024 * 1024);
    let c = cid_of(&p);
    let mut wrong = p.clone();
    wrong[900_000] ^= 1;
    let paced = |body| Behaviour {
        chunk: 32 * 1024,
        delay: Duration::from_millis(40),
        ..Behaviour::serving(body)
    };
    let s = stub(paced(wrong)).await;
    let f = fetcher(&pool, config(&[&s]), &[], Bounds::default());
    let (limits, memory) = (f.limits().clone(), f.memory().clone());
    let addr = front(Arc::new(f)).await;
    close_mid_fetch(addr, &c, &limits).await;
    // The copy and every part of the grant went at once; a drain reads on.
    // (Held until the drain's end, they would never show 0 beside it.)
    counts_when(&limits, "released at the close, draining", |n| {
        (n.image_checks, n.image_bytes, n.streams, n.drains) == (0, 0, 0, 1)
    })
    .await;
    assert!(
        s.seen.lock().unwrap().open == 1,
        "the upstream is still being read"
    );
    // The drain reaches the end of the body and proves the mismatch.
    counts_when(&limits, "the drain ended", |n| n.drains == 0).await;
    row_when(&pool, &c, "the mismatch recorded", |r| {
        r.last_failure.as_deref() == Some("cid_mismatch")
    })
    .await;
    assert!(cap.text().contains("blob_cid_mismatch"), "{}", cap.text());
    assert_eq!(
        memory.failed(&(DID.to_owned(), c.clone(), 1)),
        Some(super::fetch::Failure::Mismatch)
    );
    // A matching image's drain records the proof, as a completed check does.
    let q = png(1024 * 1024 + 7);
    let cq = cid_of(&q);
    let s = stub(paced(q)).await;
    let f = fetcher(&pool, config(&[&s]), &[], Bounds::default());
    let limits = f.limits().clone();
    let addr = front(Arc::new(f)).await;
    close_mid_fetch(addr, &cq, &limits).await;
    counts_when(&limits, "released at the close, draining", |n| {
        (n.image_checks, n.image_bytes, n.streams, n.drains) == (0, 0, 0, 1)
    })
    .await;
    let r = row_when(&pool, &cq, "the drain's proof recorded", |r| {
        r.byte_size.is_some()
    })
    .await;
    assert_eq!(r.byte_size, Some(1024 * 1024 + 7));
    assert_eq!(r.sha256.as_deref(), Some(&cq.digest()[..]));
    assert_eq!(r.detected_type.as_deref(), Some("image/png"));
    assert!(r.last_failure.is_none());
}

#[crate::testing::cairn_test]
async fn an_image_client_that_closes_with_no_drain_slot_closes_the_upstream(pool: PgPool) {
    // Paced to take 25.6 s, longer than `until` waits: the upstream is seen
    // closed only if it was closed, never because its body ran out.
    let p = png(8 * 1024 * 1024);
    let c = cid_of(&p);
    let s = stub(Behaviour {
        chunk: 32 * 1024,
        delay: Duration::from_millis(100),
        ..Behaviour::serving(p)
    })
    .await;
    let f = fetcher(&pool, config(&[&s]), &[], Bounds::default());
    let limits = f.limits().clone();
    // Every drain slot for the host is taken.
    let host = format!("{}", s.addr);
    let _held: Vec<_> = (0..super::limits::DRAINS_PER_HOST)
        .map(|_| limits.drain(&host).expect("a drain slot"))
        .collect();
    let addr = front(Arc::new(f)).await;
    close_mid_fetch(addr, &c, &limits).await;
    counts_when(&limits, "released at the close, no drain", |n| {
        (n.image_checks, n.image_bytes, n.streams, n.drains)
            == (0, 0, 0, super::limits::DRAINS_PER_HOST)
    })
    .await;
    // The stub sees the close when its connection goes, a little later.
    until("the upstream closed", async || {
        let open = s.seen.lock().unwrap().open;
        if open == 0 { Ok(()) } else { Err(open) }
    })
    .await;
    assert!(row(&pool, &c).await.is_none_or(|r| r.byte_size.is_none()));
}

#[crate::testing::cairn_test]
async fn views_record_proofs_and_failures_but_never_cap_or_type(pool: PgPool) {
    let v = video(100_000);
    let c = cid_of(&v);
    let s = stub(Behaviour::serving(v.clone())).await;
    let addr = front(Arc::new(fetcher(
        &pool,
        config(&[&s]),
        &[],
        Bounds::default(),
    )))
    .await;
    let g = fetch(addr, &c, Some("video/mp4"), None).await;
    assert_same(&g.body, &v);
    let r = row_when(&pool, &c, "the proof recorded", |r| r.sha256.is_some()).await;
    assert_eq!(r.detected_type.as_deref(), Some("video/mp4"));
    assert_eq!(r.declared_mime_type.as_deref(), Some("video/mp4"));
    assert_eq!(r.byte_size, Some(100_000));
    assert_eq!(r.sha256.as_deref(), Some(&c.digest()[..]));
    assert!(r.first_fetched_at.is_some() && r.last_failure.is_none());
    // A later 404 is "gone"; a view's cap failure only stamps the time.
    s.set(|b| b.status = Some(404));
    let addr = front(Arc::new(fetcher(
        &pool,
        config(&[&s]),
        &[],
        Bounds::default(),
    )))
    .await;
    let _ = fetch(addr, &c, None, None).await;
    let r = row_when(&pool, &c, "the failure recorded", |r| {
        r.last_failure.is_some()
    })
    .await;
    assert_eq!(r.last_failure.as_deref(), Some("gone"));
    assert!(r.last_failed_at.is_some());
    assert_eq!(r.byte_size, Some(100_000), "facts unchanged");
    // A decode-only CID is recorded nowhere.
    let d = video(5000);
    let s2 = stub(Behaviour::serving(d.clone())).await;
    let addr = front(Arc::new(fetcher(
        &pool,
        config(&[&s2]),
        &[],
        Bounds::default(),
    )))
    .await;
    let _ = get(addr, &cid_of(&d), &[("decoded", "1")], None).await;
    settle().await;
    assert!(row(&pool, &cid_of(&d)).await.is_none());
}

#[crate::testing::cairn_test]
async fn the_blob_check_proves_cap_and_type_and_views_are_then_refused(pool: PgPool) {
    let v = video(3 * 1024 * 1024);
    let c = cid_of(&v);
    let html = b"<!DOCTYPE html><html><body>an html blob</body></html>".to_vec();
    let ch = cid_of(&html);
    let s = stub(Behaviour::serving(v.clone())).await;
    let sh = stub(Behaviour::serving(html.clone())).await;
    for (cid, mime) in [(&c, "video/mp4"), (&ch, "image/png")] {
        sqlx::query("INSERT INTO subject_blob (did, cid, declared_mime_type) VALUES ($1, $2, $3)")
            .bind(DID)
            .bind(cid.canonical())
            .bind(mime)
            .execute(&pool)
            .await
            .unwrap();
    }
    let mut cfg = config(&[&s]);
    cfg.max_video_bytes = 1024 * 1024;
    // The video: a view is aborted and records no size or cap.
    let addr = front(Arc::new(fetcher(
        &pool,
        cfg.clone(),
        &[],
        Bounds::default(),
    )))
    .await;
    let g = fetch(addr, &c, None, None).await;
    assert!(g.status >= 400 || g.broken);
    // The view's failure stamps the time, off the request's path: wait for
    // it, or it could land after the reset below and hide the row from the
    // hash pass.
    let r = row_when(&pool, &c, "the view's failure stamped", |r| {
        r.last_failed_at.is_some()
    })
    .await;
    assert!(
        r.byte_size.is_none() && r.last_failure.as_deref() != Some("cap"),
        "{r:?}"
    );
    // The worker's hash pass proves it (reset the row as fresh first).
    sqlx::query("UPDATE subject_blob SET last_failed_at = NULL, last_failure = NULL")
        .execute(&pool)
        .await
        .unwrap();
    let f = fetcher(&pool, cfg.clone(), &[], Bounds::default());
    assert_eq!(f.blob_check_pass().await.unwrap(), 2);
    let r = row(&pool, &c).await.unwrap();
    assert_eq!(r.last_failure.as_deref(), Some("cap"));
    assert_eq!(r.byte_size, Some(3 * 1024 * 1024));
    assert_eq!(r.sha256.as_deref(), Some(&c.digest()[..]));
    // The next view is refused at once from the row: no request at the stub.
    let before = s.ranges().len();
    let addr = front(Arc::new(fetcher(
        &pool,
        cfg.clone(),
        &[],
        Bounds::default(),
    )))
    .await;
    let g = fetch(addr, &c, None, None).await;
    assert_eq!(g.status, 413);
    assert_eq!(g.headers[FAILURE_HEADER], "cap");
    assert_eq!(s.ranges().len(), before);
    // Raise the cap: it streams and checks again, and the proof clears it.
    let mut raised = cfg.clone();
    raised.max_video_bytes = 4 * 1024 * 1024;
    let addr = front(Arc::new(fetcher(&pool, raised, &[], Bounds::default()))).await;
    let g = fetch(addr, &c, None, None).await;
    assert_same(&g.body, &v);
    row_when(&pool, &c, "the proof clearing the cap", |r| {
        r.last_failure.is_none()
    })
    .await;
    // The HTML blob (no source for it but its own stub).
    let mut cfgh = config(&[&sh]);
    cfgh.max_video_bytes = 1024 * 1024;
    sqlx::query("UPDATE subject_blob SET last_failed_at = NULL WHERE cid = $1")
        .bind(ch.canonical())
        .execute(&pool)
        .await
        .unwrap();
    let _ = fetcher(&pool, cfgh.clone(), &[], Bounds::default())
        .blob_check_pass()
        .await
        .unwrap();
    let r = row(&pool, &ch).await.unwrap();
    assert_eq!(r.last_failure.as_deref(), Some("type"));
    let before = sh.ranges().len();
    let addr = front(Arc::new(fetcher(&pool, cfgh, &[], Bounds::default()))).await;
    let g = fetch(addr, &ch, None, None).await;
    assert_eq!(g.headers[FAILURE_HEADER], "type");
    assert_eq!(sh.ranges().len(), before);
}

#[crate::testing::cairn_test]
async fn a_blob_check_mismatch_records_no_size_and_tries_the_next_source(pool: PgPool) {
    let v = video(300_000);
    let c = cid_of(&v);
    let mut wrong = v.clone();
    wrong[200_000] ^= 1;
    let bad = stub(Behaviour::serving(wrong)).await;
    let good = stub(Behaviour::serving(v.clone())).await;
    sqlx::query("INSERT INTO subject_blob (did, cid) VALUES ($1, $2)")
        .bind(DID)
        .bind(c.canonical())
        .execute(&pool)
        .await
        .unwrap();
    let f = fetcher(&pool, config(&[&bad, &good]), &[], Bounds::default());
    f.blob_check_pass().await.unwrap();
    let r = row(&pool, &c).await.unwrap();
    assert_eq!(r.byte_size, Some(300_000));
    assert!(r.last_failure.is_none());
    // A worker check never enters the view failure memory.
    assert!(f.memory().failed(&(DID.to_owned(), c, 1)).is_none());
}

/// The check follows a source's redirect as a view does, and a 400 behind
/// one is not taken as proof that the blob is gone.
#[crate::testing::cairn_test]
async fn a_blob_check_follows_a_redirect(pool: PgPool) {
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse as _;
    let v = video(300_000);
    let c = cid_of(&v);
    let store = stub(Behaviour::serving(v.clone())).await;
    let to = format!("http://{}/b", store.addr);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = Stub {
        addr: listener.local_addr().unwrap(),
        ..store.clone()
    };
    tokio::spawn(async move {
        let app = axum::Router::new().fallback(move || {
            let to = to.clone();
            async move { (StatusCode::FOUND, [(header::LOCATION, to)]).into_response() }
        });
        let _ = axum::serve(listener, app).await;
    });
    sqlx::query("INSERT INTO subject_blob (did, cid) VALUES ($1, $2)")
        .bind(DID)
        .bind(c.canonical())
        .execute(&pool)
        .await
        .unwrap();
    for (code, failure) in [(Some(400), Some("unavailable")), (None, None)] {
        store.set(|b| b.status = code);
        sqlx::query("UPDATE subject_blob SET last_failed_at = NULL, last_failure = NULL")
            .execute(&pool)
            .await
            .unwrap();
        let f = fetcher(&pool, config(&[&source]), &[], Bounds::default());
        assert_eq!(f.blob_check_pass().await.unwrap(), 1);
        let r = row(&pool, &c).await.unwrap();
        assert_eq!(r.last_failure.as_deref(), failure);
        assert_eq!(r.byte_size, code.is_none().then_some(300_000));
    }
}

/// Blobs that stay under cairn's own takedown, more than a pass takes, hold
/// up neither a new blob nor one whose takedown was lifted.
#[crate::testing::cairn_test]
async fn blobs_still_taken_down_do_not_hold_up_the_others(pool: PgPool) {
    let new = video(5000);
    let lifted = video(6000);
    let s_new = stub(Behaviour::serving(new.clone())).await;
    let s_lifted = stub(Behaviour::serving(lifted.clone())).await;
    // An account that sorts first, taken down at its PDS.
    let held = crate::testing::plc("aheld");
    assert!(held.as_str() < DID);
    let pds = "https://pds.example";
    sqlx::query(
        "INSERT INTO stored_did_document (did, document, resolved_at)
         VALUES ($1, $2, clock_timestamp())",
    )
    .bind(&held)
    .bind(json!({"id": held, "service": [{
        "id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": pds
    }]}))
    .execute(&pool)
    .await
    .unwrap();
    crate::testing::OutboxFixture::account(&held)
        .target("did:web:pds.example", pds)
        .insert(&pool)
        .await;
    let insert = async |did: &str, cid: &BlobCid, failure: Option<&str>| {
        sqlx::query(
            "INSERT INTO subject_blob (did, cid, last_failure, last_failed_at)
             VALUES ($1, $2, $3, CASE WHEN $3::text IS NOT NULL THEN clock_timestamp() END)",
        )
        .bind(did)
        .bind(cid.canonical())
        .bind(failure)
        .execute(&pool)
        .await
        .unwrap();
    };
    for n in 0..=super::check::BATCH {
        let c = cid_of(format!("held {n}").as_bytes());
        insert(&held, &c, Some("own_takedown")).await;
    }
    let (c_new, c_lifted) = (cid_of(&new), cid_of(&lifted));
    insert(DID, &c_new, None).await;
    insert(DID, &c_lifted, Some("own_takedown")).await;
    let f = fetcher(&pool, config(&[&s_new, &s_lifted]), &[], Bounds::default())
        .with_own_takedown(crate::testing::own_takedown_rule());
    let proved = async |c: &BlobCid| row(&pool, c).await.unwrap().sha256.is_some();
    assert_eq!(f.blob_check_pass().await.unwrap(), 1, "the new one");
    assert!(proved(&c_new).await && !proved(&c_lifted).await);
    assert_eq!(f.blob_check_pass().await.unwrap(), 1, "the lifted one");
    assert!(proved(&c_lifted).await);
    // It starts over with the held ones, none of them asked for.
    assert_eq!(f.blob_check_pass().await.unwrap(), 0);
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM subject_blob WHERE did = $1 AND last_failure = 'own_takedown'
             AND sha256 IS NULL",
    )
    .bind(&held)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, super::check::BATCH + 1);
}

#[test]
fn rows_refuse_only_on_proved_facts() {
    let cfg = config(&[]);
    let proved = |kind: &str, ty: &str, size: i64| Row {
        detected_type: Some(ty.into()),
        byte_size: Some(size),
        sha256: Some(vec![0; 32]),
        last_failure: Some(kind.into()),
        ..Row::default()
    };
    assert!(refusal_from_row(&proved("type", "", 10), false, &cfg).is_some());
    assert!(refusal_from_row(&proved("cap", "video/mp4", 400_000_000), false, &cfg).is_some());
    assert!(
        refusal_from_row(&proved("cap", "video/mp4", 200_000_000), false, &cfg).is_none(),
        "the cap was raised"
    );
    // A declared image proved to be a 50 MB video: refused on the image path.
    let big = Row {
        last_failure: None,
        ..proved("cap", "video/mp4", 50_000_000)
    };
    assert!(refusal_from_row(&big, true, &cfg).is_some());
    assert!(refusal_from_row(&big, false, &cfg).is_none());
    // An unproved failure refuses nothing.
    let unproved = Row {
        sha256: None,
        ..proved("type", "", 10)
    };
    assert!(refusal_from_row(&unproved, false, &cfg).is_none());
}

#[test]
fn a_kryphocron_posts_gated_embed_is_not_a_clear_field() {
    let a = cid_of(b"clear");
    let b = cid_of(b"gated");
    let bref = |c: &BlobCid| json!({"$type": "blob", "ref": {"$link": c.canonical()}, "mimeType": "image/png", "size": 1});
    let value: LexValue = value_from_json(&json!({
        "embedBlobs": [bref(&a)],
        "embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "", "image": bref(&b)}]}
    }))
    .unwrap();
    let kryphocron = clear_refs(
        "at://did:plc:xzaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/1",
        &value,
    );
    assert!(kryphocron.contains_key(&a) && !kryphocron.contains_key(&b));
    let public = clear_refs(
        "at://did:plc:xzaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1",
        &value,
    );
    assert!(public.contains_key(&a) && public.contains_key(&b));
    // A tail-sized constant check (the drain test relies on it).
    assert_eq!(TAIL, 65536);
}
