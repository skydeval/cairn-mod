//! The grant ledger: the grant, the host and session shares, and the
//! release of a grant whose head shows a video, at the ledger level.

use std::collections::HashSet;
use std::time::Duration;

use tokio::time::Instant;

use super::limits::{IMAGES_PER_HOST, LimitConfig, Limits, STREAMS_PER_HOST};

fn limits(streams: usize, image_checks: usize, exempt: &[&str]) -> std::sync::Arc<Limits> {
    Limits::new(LimitConfig {
        streams,
        image_checks,
        exempt: exempt
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<HashSet<_>>(),
    })
}

fn soon() -> Instant {
    Instant::now() + Duration::from_millis(50)
}

#[tokio::test]
async fn a_grant_is_all_or_nothing_and_waits_holding_nothing() {
    let l = limits(32, 8, &["community.example"]);
    // The exempt host's 8 per-host streams are held by videos.
    let mut videos = Vec::new();
    for _ in 0..STREAMS_PER_HOST {
        videos.push(l.stream("community.example", soon()).await.unwrap());
    }
    assert!(l.stream("community.example", soon()).await.is_none());
    // An image there waits, holding no image-check slot, and gets none.
    let waiting = {
        let l = l.clone();
        tokio::spawn(async move {
            l.grant(
                "community.example",
                b"s1",
                Instant::now() + Duration::from_millis(300),
            )
            .await
            .is_some()
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        l.counts().image_checks,
        0,
        "a waiting request holds nothing"
    );
    // An image from another host is granted meanwhile.
    let other = l.grant("pds.other.example", b"s2", soon()).await;
    assert!(other.is_some());
    assert_eq!(l.counts().image_checks, 1);
    assert!(!waiting.await.unwrap(), "busy at the deadline");
    // A freed stream lets the waiting kind through.
    drop(videos.pop());
    assert!(l.grant("community.example", b"s1", soon()).await.is_some());
}

#[tokio::test]
async fn the_host_share_holds_two_except_for_an_enforcement_host() {
    let l = limits(32, 8, &["community.example"]);
    let a = l.grant("slow.example", b"s1", soon()).await.unwrap();
    let b = l.grant("slow.example", b"s2", soon()).await.unwrap();
    assert!(l.grant("slow.example", b"s3", soon()).await.is_none());
    assert_eq!(IMAGES_PER_HOST, 2);
    // Another host is served.
    assert!(l.grant("fast.example", b"s3", soon()).await.is_some());
    // The share is released with the fetch parts, not the global slot.
    let (_ha, fa) = a;
    drop(fa);
    assert!(l.grant("slow.example", b"s4", soon()).await.is_some());
    drop(b);
    // The exempt host has no share.
    let mut held = Vec::new();
    for i in 0..5u8 {
        held.push(l.grant("community.example", &[i], soon()).await.unwrap());
    }
    assert_eq!(held.len(), 5);
}

#[tokio::test]
async fn the_session_share_is_half_the_limit_rounded_up() {
    let l = limits(32, 7, &["community.example"]);
    assert_eq!(l.config().session_share(), 4);
    let mut mine = Vec::new();
    for _ in 0..4 {
        mine.push(
            l.grant("community.example", b"slow-session", soon())
                .await
                .unwrap(),
        );
    }
    assert_eq!(l.session_holds(b"slow-session"), 4);
    assert!(
        l.grant("community.example", b"slow-session", soon())
            .await
            .is_none()
    );
    assert!(
        l.grant("community.example", b"other", soon())
            .await
            .is_some()
    );
}

#[tokio::test]
async fn a_video_head_under_a_grant_keeps_only_its_stream_slot() {
    let l = limits(32, 8, &[]);
    let (hold, fetch) = l.grant("h.example", b"s", soon()).await.unwrap();
    assert_eq!(l.counts().image_checks, 1);
    assert_eq!(l.counts().streams, 1);
    drop(hold);
    let slot = fetch.into_stream();
    assert!(slot.is_some());
    assert_eq!(l.counts().image_checks, 0);
    assert_eq!(l.session_holds(b"s"), 0);
    assert_eq!(l.counts().streams, 1, "the stream slot is kept");
    // The host share went with it: two more grants fit on the host.
    let _x = l.grant("h.example", b"a", soon()).await.unwrap();
    let _y = l.grant("h.example", b"b", soon()).await.unwrap();
    drop(slot);
    assert_eq!(l.counts().streams, 2);
}

#[tokio::test]
async fn a_retry_keeps_its_slot_only_when_the_next_host_is_free_now() {
    let l = limits(32, 8, &[]);
    let (hold, fetch) = l.grant("first.example", b"s", soon()).await.unwrap();
    drop(fetch);
    // The next host has its streams held.
    let mut busy = Vec::new();
    for _ in 0..STREAMS_PER_HOST {
        busy.push(l.stream("next.example", soon()).await.unwrap());
    }
    assert!(l.try_fetch("next.example").is_none());
    // The caller then releases its hold; the gauge drops at once.
    drop(hold);
    assert_eq!(l.counts().image_checks, 0);
    busy.clear();
    assert!(l.try_fetch("next.example").is_some());
}

#[tokio::test]
async fn image_bytes_are_accounted_and_released() {
    let l = limits(32, 8, &[]);
    let (mut hold, _f) = l.grant("h.example", b"s", soon()).await.unwrap();
    hold.add_bytes(65536);
    hold.add_bytes(65536);
    assert_eq!(l.counts().image_bytes, 131072);
    drop(hold);
    assert_eq!(l.counts().image_bytes, 0);
}

#[tokio::test]
async fn drains_have_their_own_limit() {
    let l = limits(1, 1, &[]);
    let _s = l.stream("h.example", soon()).await.unwrap();
    let a = l.drain("h.example").unwrap();
    let _b = l.drain("h.example").unwrap();
    assert!(l.drain("h.example").is_none(), "two per host");
    let mut others: Vec<_> = (0..6)
        .map(|i| l.drain(&format!("o{i}.example")).unwrap())
        .collect();
    assert!(l.drain("o9.example").is_none(), "eight in all");
    drop(a);
    assert!(l.drain("h.example").is_some());
    others.clear();
    assert_eq!(l.counts().drains, 1);
}
