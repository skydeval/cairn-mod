//! The image check path and grants, end to end against blob stubs:
//! the copy's memory, the grant, the host and session shares, and the
//! release of a grant whose head shows a video.

use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::fetch::{Bounds, FAILURE_HEADER};
use super::fetch_tests::{
    Behaviour, assert_same, cid_of, config, counts_when, fetch, fetch_as, fetcher, front, stub,
    until, video,
};
use super::kind::tests::png;
use super::limits::{memory_bound, parse_cgroup_limit};
use crate::testing::log_capture::Capture;

fn quick() -> Bounds {
    Bounds {
        start_limit: Duration::from_millis(600),
        ..Bounds::default()
    }
}

#[crate::testing::cairn_test]
async fn a_mismatch_at_the_first_source_is_answered_by_the_next(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    let p = png(200_000);
    let mut wrong = p.clone();
    // A unique run of bytes the client must never see.
    wrong[100_000..100_016].copy_from_slice(b"WRONG-BYTES-HERE");
    let pds = stub(Behaviour::serving(wrong)).await;
    let mirror = stub(Behaviour::serving(p.clone())).await;
    let f = fetcher(&pool, config(&[&pds, &mirror]), &[], Bounds::default());
    let limits = f.limits().clone();
    let addr = front(Arc::new(f)).await;
    let g = fetch(addr, &cid_of(&p), Some("image/png"), None).await;
    assert_eq!(g.status, 200);
    assert_same(&g.body, &p);
    assert!(!g.body.windows(16).any(|w| w == b"WRONG-BYTES-HERE"));
    assert!(cap.text().contains("blob_cid_mismatch"));
    // Everything is released once the response has ended.
    counts_when(&limits, "everything released", |c| {
        (c.image_checks, c.streams, c.image_bytes) == (0, 0, 0)
    })
    .await;
}

#[crate::testing::cairn_test]
async fn the_cap_holds_on_received_bytes(pool: PgPool) {
    let p = png(3 * 1024 * 1024);
    let mut cfg = config(&[]);
    cfg.max_image_bytes = 1024 * 1024;
    for length in [None, Some(Some(500_000)), Some(None)] {
        let s = stub(Behaviour {
            length,
            ..Behaviour::serving(p.clone())
        })
        .await;
        let mut cfg = cfg.clone();
        cfg.sources = config(&[&s]).sources;
        let f = fetcher(&pool, cfg, &[], Bounds::default());
        let limits = f.limits().clone();
        let addr = front(Arc::new(f)).await;
        let g = fetch(addr, &cid_of(&p), Some("image/png"), None).await;
        assert!(g.status >= 400, "{length:?}");
        assert!(g.body.is_empty(), "{length:?}");
        counts_when(&limits, "the copy dropped", |c| c.image_bytes == 0).await;
    }
    // A declared length over the cap fails before the body is read on.
    let s = stub(Behaviour::serving(p.clone())).await;
    let mut cfg2 = cfg.clone();
    cfg2.sources = config(&[&s]).sources;
    let addr = front(Arc::new(fetcher(&pool, cfg2, &[], Bounds::default()))).await;
    let g = fetch(addr, &cid_of(&p), Some("image/png"), None).await;
    assert_eq!(g.headers[FAILURE_HEADER], "cap");
}

#[crate::testing::cairn_test]
async fn the_grant_is_held_through_the_fetch_and_the_copy_is_counted(pool: PgPool) {
    let p = png(512 * 1024);
    let s = stub(Behaviour {
        chunk: 16 * 1024,
        delay: Duration::from_millis(20),
        ..Behaviour::serving(p.clone())
    })
    .await;
    let f = fetcher(&pool, config(&[&s]), &[], Bounds::default());
    let limits = f.limits().clone();
    let addr = front(Arc::new(f)).await;
    let cid = cid_of(&p);
    let job = tokio::spawn(async move { fetch(addr, &cid, Some("image/png"), None).await });
    // Mid-fetch (the body takes 640 ms at the stub's pace).
    let c = counts_when(&limits, "fetching, a copy held", |c| {
        c.image_checks == 1 && c.image_bytes > 0
    })
    .await;
    assert_eq!((c.image_checks, c.streams), (1, 1), "{c:?}");
    assert!(c.image_bytes.is_multiple_of(65536), "{c:?}");
    assert!(c.image_bytes <= 512 * 1024 + 65536);
    let g = job.await.unwrap();
    assert_same(&g.body, &p);
    counts_when(&limits, "the grant released", |c| c.image_checks == 0).await;
}

#[crate::testing::cairn_test]
async fn the_host_share_is_two_except_for_an_enforcement_host(pool: PgPool) {
    let p = png(256 * 1024);
    let slow = Behaviour {
        chunk: 16 * 1024,
        delay: Duration::from_millis(100),
        ..Behaviour::serving(p.clone())
    };
    let s = stub(slow.clone()).await;
    let other = stub(Behaviour::serving(png(5000))).await;
    let f = fetcher(&pool, config(&[&s]), &[], quick());
    let addr = front(Arc::new(f)).await;
    let cid = cid_of(&p);
    let mut jobs = Vec::new();
    for i in 0..3 {
        let cid = cid.clone();
        jobs.push(tokio::spawn(async move {
            fetch_as(addr, &cid, Some("image/png"), None, &format!("s{i}")).await
        }));
    }
    // Meanwhile an image from another host is served.
    let addr2 = front(Arc::new(fetcher(&pool, config(&[&other]), &[], quick()))).await;
    let g = fetch(addr2, &cid_of(&png(5000)), Some("image/png"), None).await;
    assert_eq!(g.status, 200);
    let mut statuses: Vec<u16> = Vec::new();
    for j in jobs {
        statuses.push(j.await.unwrap().status);
    }
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 200, 503], "two fetch, the third is busy");
    assert!(s.seen.lock().unwrap().max_open <= 2);

    // Named in [[enforcement.pds]]: no host share.
    let s = stub(slow).await;
    let f = fetcher(&pool, config(&[&s]), &[&s], quick());
    let addr = front(Arc::new(f)).await;
    let mut jobs = Vec::new();
    for i in 0..3 {
        let cid = cid.clone();
        jobs.push(tokio::spawn(async move {
            fetch_as(addr, &cid, Some("image/png"), None, &format!("s{i}")).await
        }));
    }
    for j in jobs {
        assert_eq!(j.await.unwrap().status, 200);
    }
    assert_eq!(s.seen.lock().unwrap().max_open, 3);
}

#[crate::testing::cairn_test]
async fn the_session_share_is_half_the_limit(pool: PgPool) {
    let p = png(256 * 1024);
    let s = stub(Behaviour {
        chunk: 16 * 1024,
        delay: Duration::from_millis(100),
        ..Behaviour::serving(p.clone())
    })
    .await;
    let mut cfg = config(&[&s]);
    cfg.max_concurrent_image_checks = 2;
    let f = fetcher(&pool, cfg, &[&s], quick());
    let limits = f.limits().clone();
    let addr = front(Arc::new(f)).await;
    let cid = cid_of(&p);
    let first = {
        let cid = cid.clone();
        tokio::spawn(async move { fetch_as(addr, &cid, Some("image/png"), None, "slow").await })
    };
    // The first image holds its session's one share (its body takes 1.6 s
    // at the stub's pace, longer than the 600 ms start limit below).
    until("the first image granted", async || {
        let n = limits.session_holds(b"slow");
        if n == 1 { Ok(()) } else { Err(n) }
    })
    .await;
    // The same session's second image is busy; another session's is served.
    let second = fetch_as(addr, &cid, Some("image/png"), None, "slow").await;
    assert_eq!(second.status, 503);
    assert!(second.body.is_empty());
    let other = fetch_as(addr, &cid, Some("image/png"), None, "other").await;
    assert_eq!(other.status, 200);
    assert_eq!(first.await.unwrap().status, 200);
}

#[crate::testing::cairn_test]
async fn a_video_head_after_a_requeue_releases_the_image_slot_at_once(pool: PgPool) {
    // The head request shows a PNG; the whole request that follows the
    // grant shows a video: the video plays on its stream slot alone.
    let v = video(1024 * 1024);
    let s = stub(Behaviour {
        chunk: 64 * 1024,
        delay: Duration::from_millis(60),
        then: Some(v.clone()),
        ..Behaviour::serving(png(8000))
    })
    .await;
    let f = fetcher(&pool, config(&[&s]), &[], Bounds::default());
    let limits = f.limits().clone();
    let addr = front(Arc::new(f)).await;
    let cid = cid_of(&v);
    let job = tokio::spawn(async move { fetch(addr, &cid, None, Some("bytes=0-1")).await });
    // The whole request is made and plays on its stream slot alone (an
    // image slot kept until the end would never show 0 beside a stream).
    until("the video playing on its stream slot alone", async || {
        let c = limits.counts();
        let whole = s.ranges().len() == 2;
        if whole && c.image_checks == 0 && c.streams == 1 {
            Ok(())
        } else {
            Err((whole, c))
        }
    })
    .await;
    assert_eq!(limits.session_holds(b"session"), 0);
    let g = job.await.unwrap();
    assert_eq!(g.status, 200);
    assert_same(&g.body, &v);
    assert_eq!(s.ranges(), [Some("bytes=0-4095".into()), None]);
}

#[crate::testing::cairn_test]
async fn a_slow_reader_is_ended_at_the_send_bound(pool: PgPool) {
    let p = png(9 * 1024 * 1024);
    let s = stub(Behaviour::serving(p.clone())).await;
    let f = fetcher(
        &pool,
        config(&[&s]),
        &[],
        Bounds {
            image_send: Duration::from_millis(800),
            ..Bounds::default()
        },
    );
    let limits = f.limits().clone();
    let addr = front(Arc::new(f)).await;
    // A client that sends its request and reads nothing.
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /?cid={}&mime=image%2Fpng&session=x HTTP/1.1\r\nHost: x\r\n\r\n",
        cid_of(&p).canonical()
    );
    sock.write_all(req.as_bytes()).await.unwrap();
    counts_when(&limits, "the image granted", |c| c.image_checks == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(limits.counts().image_checks, 1, "held while it sends");
    // Released at the send bound (800 ms from the send's start); with no
    // bound, a client that never reads would hold it past `until`'s wait.
    counts_when(&limits, "released at the send bound", |c| {
        (c.image_checks, c.image_bytes) == (0, 0)
    })
    .await;
    // The client never gets the whole image.
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut got)).await;
    assert!(got.len() < p.len(), "{}", got.len());
}

#[test]
fn the_memory_bound_and_the_cgroup_limit() {
    let mut cfg = config(&[]);
    cfg.max_concurrent_image_checks = 8;
    assert_eq!(memory_bound(&cfg), 8 * (10 * 1024 * 1024 + 65536));
    assert_eq!(parse_cgroup_limit("max\n"), None);
    assert_eq!(parse_cgroup_limit("536870912\n"), Some(536_870_912));
    assert_eq!(parse_cgroup_limit("9223372036854771712"), None);
}
