//! The Media wall: the batch bar is exactly the intersection of the cases'
//! offers; every thumbnail is veiled; Select similar ticks by each key; and
//! a refused case doesn't stop the batch.

use std::collections::HashSet;

use chrono::{Duration, Utc};
use proto_blue::lex_data::Cid;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::model::cid::BlobCid;
use crate::testing::fixtures::{ReportFixture, TestSubject, VersionFixture};
use crate::ui::kryphocron_tests::stored;
use crate::ui::reports_tests::{MODERATOR, env, signed_in_as};

/// The batch bar over any group of cases is exactly the batch actions every
/// one of them offers: each one-press reversible Resolve offer (a label,
/// Dismiss) that all of them carry, once, and nothing else, over the
/// registry's whole permission matrix.
#[test]
fn the_batch_bar_is_the_intersection_of_the_offers() {
    let matrix = crate::ui::registry::tests::matrix_offers();
    let offers: Vec<Vec<Offer>> = matrix.into_iter().map(|(_, o)| o).collect();
    let mut groups: Vec<Vec<Vec<Offer>>> = Vec::new();
    for size in [1, 2, 3, 7] {
        for g in offers.chunks(size) {
            groups.push(g.to_vec());
        }
    }
    groups.push(offers.clone());
    let mut seen: HashSet<ActionId> = HashSet::new();
    let mut nonempty = 0;
    for g in &groups {
        let got = bar(g);
        // What each case offers that a batch may do, by key.
        let batchable = |o: &Offer| {
            o.method == Method::Post
                && o.def.form == Form::Direct
                && (o.def.reversible.is_some() || o.id == ActionId::Dismiss)
                && o.path.ends_with("/resolve")
        };
        let keys_of = |case: &Vec<Offer>| -> HashSet<String> {
            case.iter()
                .filter(|o| batchable(o))
                .map(|o| match o.id {
                    ActionId::Dismiss => "dismiss".to_owned(),
                    _ => format!(
                        "label:{}",
                        o.fields
                            .iter()
                            .find(|(k, _)| k == "create")
                            .map(|(_, v)| v.as_str())
                            .unwrap()
                    ),
                })
                .collect()
        };
        let mut want: HashSet<String> = keys_of(&g[0]);
        for case in &g[1..] {
            want = want.intersection(&keys_of(case)).cloned().collect();
        }
        let got_keys: HashSet<String> = got.iter().map(|b| b.key.clone()).collect();
        assert_eq!(got_keys, want);
        assert_eq!(got_keys.len(), got.len(), "each once");
        for b in &got {
            assert!(
                matches!(b.id, ActionId::Dismiss | ActionId::Label(_)),
                "{:?}",
                b.id
            );
            // The very offer of the first case, unchanged.
            assert!(
                g[0].iter()
                    .any(|o| o.id == b.id && o.label == b.label && batch_of(o).as_ref() == Some(b))
            );
            seen.insert(match b.id {
                ActionId::Label(_) => ActionId::Label(1),
                x => x,
            });
        }
        nonempty += usize::from(!got.is_empty());
    }
    assert!(nonempty > 0);
    assert!(seen.contains(&ActionId::Dismiss) && seen.contains(&ActionId::Label(1)));
    assert!(bar(&[]).is_empty());
    // Nothing that opens a form, can't be undone, or isn't a Resolve.
    for case in &offers {
        for o in case {
            if batch_of(o).is_some() {
                assert!(o.def.form == Form::Direct && o.path.ends_with("/resolve"));
            }
            if matches!(
                o.id,
                ActionId::Takedown
                    | ActionId::LabelPick
                    | ActionId::Escalate
                    | ActionId::Assign
                    | ActionId::AppealKeep
            ) {
                assert!(batch_of(o).is_none(), "{:?}", o.id);
            }
        }
    }
}

fn did(c: char) -> String {
    format!("did:plc:wall{c}z{}", "a".repeat(18))
}

fn blob(seed: &str) -> String {
    BlobCid::from_cid(&Cid::for_raw(seed.as_bytes()))
        .unwrap()
        .canonical()
}

const LINK: &str = "https://spam.example";

/// A post by `who` with image `image`, and the link when `link`; with an
/// open report on it.
async fn post_with(pool: &PgPool, who: &str, image: Option<&str>, link: bool) -> i64 {
    let post = TestSubject::public_post(who, "1");
    let mut v = json!({"$type": "app.bsky.feed.post", "text": "plain words",
                       "createdAt": "2026-11-01T00:00:00.000Z"});
    if link {
        v["text"] = Value::from(format!("see {LINK}"));
        v["facets"] = json!([{"index": {"byteStart": 4, "byteEnd": 4 + LINK.len()},
                              "features": [{"$type": "app.bsky.richtext.facet#link", "uri": LINK}]}]);
    }
    if let Some(cid) = image {
        v["embed"] = json!({"$type": "app.bsky.embed.images", "images": [
            {"alt": "a picture", "image": {"$type": "blob", "ref": {"$link": cid},
                                           "mimeType": "image/png", "size": 10}}]});
    }
    let (cid, block) = stored(&v);
    VersionFixture::new(&post, &cid)
        .value(block)
        .insert(pool)
        .await;
    ReportFixture::new(&post).insert(pool).await.0
}

/// A captured profile of `who`, created `days` ago.
async fn profile(pool: &PgPool, who: &str, days: i64) {
    let p = TestSubject::record(who, "app.bsky.actor.profile", "self");
    let created = (Utc::now() - Duration::days(days)).to_rfc3339();
    let (cid, block) = stored(&json!({"$type": "app.bsky.actor.profile",
                                      "displayName": "someone", "createdAt": created}));
    VersionFixture::new(&p, &cid)
        .value(block)
        .insert(pool)
        .await;
}

async fn status_of(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `name="value"`'s value in `tag`.
fn attr(tag: &str, name: &str) -> Option<String> {
    let key = format!(" {name}=\"");
    let at = tag.find(&key)? + key.len();
    let len = tag[at..].find('"')?;
    Some(tag[at..at + len].to_owned())
}

/// Each tile of `html`: `(its account, its key, ticked)`.
fn tiles_of(html: &str) -> Vec<(String, String, bool)> {
    html.match_indices("<li class=\"wall-tile")
        .map(|(i, _)| {
            let t = &html[i..i + html[i..].find("</li>").expect("a closed tile")];
            let head = &t[..t.find('>').unwrap()];
            let key = attr(head, "data-case").unwrap();
            let open = "<span class=\"wall-who\">";
            let who = t[t.find(open).unwrap() + open.len()..]
                .split('<')
                .next()
                .unwrap()
                .to_owned();
            (who, key, head.contains(" ticked"))
        })
        .collect()
}

fn ticked(html: &str) -> Vec<String> {
    let mut v: Vec<String> = tiles_of(html)
        .into_iter()
        .filter(|t| t.2)
        .map(|t| t.0)
        .collect();
    v.sort();
    v
}

fn sorted(v: &[&String]) -> Vec<String> {
    let mut v: Vec<String> = v.iter().map(|s| (*s).clone()).collect();
    v.sort();
    v
}

/// Each `data-batch` of `html`.
fn batch_in(html: &str) -> Vec<String> {
    html.match_indices("data-batch=\"")
        .map(|(i, m)| {
            let rest = &html[i + m.len()..];
            rest[..rest.find('"').unwrap()].to_owned()
        })
        .collect()
}

/// The wall veils every thumbnail and leaves out cases with no media;
/// Select similar ticks the cases sharing an image (by CID across accounts,
/// or by bytes), a link, or a young account's age, and `by` narrows it;
/// the ticks give the bar; and a batch acts on each case through its
/// Resolve, a refused case listed while the rest go on.
#[crate::testing::cairn_test]
async fn the_wall_veils_selects_similar_and_acts_case_by_case(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let (a, b, c, d, f, g, h, x) = (
        did('b'),
        did('c'),
        did('d'),
        did('e'),
        did('f'),
        did('g'),
        did('h'),
        did('j'),
    );
    let one = blob("one");
    let ra = post_with(&pool, &a, Some(&one), true).await;
    let rb = post_with(&pool, &b, Some(&one), false).await;
    let rc = post_with(&pool, &c, Some(&blob("two")), true).await;
    post_with(&pool, &d, Some(&blob("three")), false).await;
    post_with(&pool, &f, Some(&blob("four")), false).await;
    post_with(&pool, &g, Some(&blob("five")), false).await;
    let six = blob("six");
    post_with(&pool, &h, Some(&six), false).await;
    // No media: not on the wall.
    post_with(&pool, &x, None, true).await;
    // The same bytes under another CID, as cairn stored them.
    for (who, cid) in [(&a, &one), (&h, &six)] {
        sqlx::query("INSERT INTO subject_blob (did, cid, sha256) VALUES ($1, $2, $3)")
            .bind(who)
            .bind(cid)
            .bind(vec![7u8; 32])
            .execute(&pool)
            .await
            .unwrap();
    }
    // Two accounts a few days old; one old; the rest unknown.
    profile(&pool, &d, 2).await;
    profile(&pool, &f, 3).await;
    profile(&pool, &a, 400).await;

    let (s, html) = e.get(PATH, &m).await;
    assert_eq!(s, 200, "{html}");
    let tiles = tiles_of(&html);
    let shown: Vec<&str> = tiles.iter().map(|t| t.0.as_str()).collect();
    assert_eq!(tiles.len(), 7, "{shown:?}");
    assert!(!shown.contains(&x.as_str()), "a case with no media");
    // Every thumbnail veiled, each its own control, none inside the tick.
    assert_eq!(
        crate::ui::preview::unveiled_media(&html),
        Vec::<String>::new()
    );
    assert_eq!(html.matches("<details class=\"veil-toggle\">").count(), 7);
    assert!(!html.contains("autoplay"));
    for (i, _) in html.match_indices("<label class=\"wall-pick\">") {
        let l = &html[i..i + html[i..].find("</label>").unwrap()];
        assert!(!l.contains("<img") && !l.contains("veil"), "{l}");
    }
    // Nothing ticked: the bar is every case's, Dismiss (no label is
    // suggested here).
    assert!(ticked(&html).is_empty());
    assert_eq!(batch_in(&html), ["dismiss"], "{html}");
    let key = |who: &str| tiles.iter().find(|t| t.0 == who).unwrap().1.clone();

    // Select similar, any key: the same CID from another account, the same
    // bytes, the same link.
    let similar = |who: &str, by: &str| {
        WallQuery {
            similar: key(who),
            by: by.to_owned(),
            ..WallQuery::default()
        }
        .link()
    };
    let (s, html) = e.get(&similar(&a, ""), &m).await;
    assert_eq!(s, 200, "{html}");
    assert_eq!(ticked(&html), sorted(&[&a, &b, &c, &h]), "{html}");
    assert!(html.contains("Ticked 3 cases that share"), "{html}");
    assert_eq!(batch_in(&html), ["dismiss"]);
    // Narrowed to one key.
    let (_, html) = e.get(&similar(&a, "image"), &m).await;
    assert_eq!(ticked(&html), sorted(&[&a, &b, &h]));
    let (_, html) = e.get(&similar(&a, "link"), &m).await;
    assert_eq!(ticked(&html), sorted(&[&a, &c]));
    // A young account's age: the two a few days old; not the old one nor
    // those with no profile.
    let (_, html) = e.get(&similar(&d, ""), &m).await;
    assert_eq!(ticked(&html), sorted(&[&d, &f]), "{html}");
    assert!(html.contains("Account under a week old"));
    let (_, html) = e.get(&similar(&g, ""), &m).await;
    assert_eq!(ticked(&html), sorted(&[&g]));

    // "Show the actions" comes back with the ticks.
    let (s, loc, body) = e
        .post(
            ACT_PATH,
            &m,
            &[
                ("csrf", &m.csrf),
                ("show", "1"),
                ("case", &key(&a)),
                ("case", &key(&b)),
            ],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    let (_, html) = e.get(&loc, &m).await;
    assert_eq!(ticked(&html), sorted(&[&a, &b]));
    assert!(html.contains("The 2 ticked cases:"));

    // The batch: a refused case first (no longer open), a key that is no
    // case, then two that go through, each by its own Resolve.
    sqlx::query("UPDATE report SET status = 'closed' WHERE id = $1")
        .bind(rc)
        .execute(&pool)
        .await
        .unwrap();
    let (s, _, html) = e
        .post(
            ACT_PATH,
            &m,
            &[
                ("csrf", &m.csrf),
                ("act", "dismiss"),
                ("case", &key(&c)),
                ("case", "not-a-case"),
                ("case", &key(&a)),
                ("case", &key(&b)),
            ],
        )
        .await;
    assert_eq!(s, 200, "{html}");
    assert!(html.contains("2 of 4 done"), "{html}");
    assert_eq!(html.matches("class=\"wall-line ok\"").count(), 2);
    assert_eq!(html.matches("class=\"wall-line bad\"").count(), 2);
    assert!(html.contains("This case is no longer open to you."));
    assert_eq!(status_of(&pool, ra).await, "closed");
    assert_eq!(status_of(&pool, rb).await, "closed");
    // An action no ticked case offers is refused on each, and changes nothing.
    let rd: i64 = sqlx::query_scalar("SELECT id FROM report WHERE did = $1")
        .bind(&d)
        .fetch_one(&pool)
        .await
        .unwrap();
    let (s, _, html) = e
        .post(
            ACT_PATH,
            &m,
            &[("csrf", &m.csrf), ("act", "label:nope"), ("case", &key(&d))],
        )
        .await;
    assert_eq!(s, 200, "{html}");
    assert!(
        html.contains("0 of 1 done") && html.contains("Not offered"),
        "{html}"
    );
    assert_eq!(status_of(&pool, rd).await, "open");
    // No CSRF token: refused outright.
    let (s, _, _) = e
        .post(ACT_PATH, &m, &[("act", "dismiss"), ("case", &key(&d))])
        .await;
    assert_ne!(s, 200);
    assert_eq!(status_of(&pool, rd).await, "open");
}
