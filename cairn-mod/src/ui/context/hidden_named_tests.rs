//! A hidden post's quoted hidden post on its subject screen: shown only
//! under the reveal basis, to the moderation team, as Umbrae's rules read
//! the quoting post.

use chrono::Utc;
use serde_json::json;
use sqlx::PgPool;

use super::{HiddenNamedTemplate, Viewing, hidden_named};
use crate::model::record::{check_version, encode_block, value_from_json};
use crate::model::subject::Subject;
use crate::testing::fixtures::{EventFixture, TestSubject};
use askama::Template;

const OWNER: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const QUOTED_AUTHOR: &str = "did:plc:quotedzaaaaaaaaaaaaaaaaa";
const AT: &str = "2026-11-15T10:00:00.000Z";

fn in_group(skey: &str, author: &str, rkey: &str) -> String {
    format!("at://{OWNER}/space/tools.umbrae.space/{skey}/{author}/tools.umbrae.post/{rkey}")
}

/// Store `value` as a version of the hidden post `uri` by `did`; its CID.
async fn store(pool: &PgPool, uri: &str, did: &str, value: &serde_json::Value) -> String {
    let cid = check_version(value, None).unwrap().cid.canonical();
    sqlx::query(
        "INSERT INTO subject_snapshot
             (uri, did, cid, value_cbor, source, cid_source, provenance, e5_fallback,
              fetched_at, observed_at)
         VALUES ($1, $2, $3, $4, 'prism_index', 'given', 'index', false,
                 clock_timestamp(), clock_timestamp())",
    )
    .bind(uri)
    .bind(did)
    .bind(&cid)
    .bind(encode_block(&value_from_json(value).unwrap()).unwrap())
    .execute(pool)
    .await
    .unwrap();
    cid
}

fn quoting(quoted: &str, cid: &str) -> serde_json::Value {
    json!({
        "$type": "tools.umbrae.post", "text": "look at this", "createdAt": AT,
        "embed": {"$type": "app.bsky.embed.record", "record": {"uri": quoted, "cid": cid}}
    })
}

/// No basis, nothing; with an event on the quoting post's author's account,
/// the quoted post shows, its text from the version cairn holds, its author
/// the quoted post's own (not the Umbrae's owner); never to a member off
/// the moderation team. A quote Umbrae refuses (another Umbrae's post) is
/// never named, and a quoted post cairn cannot read shows as its link.
#[crate::testing::cairn_test]
async fn a_quoted_hidden_post_shows_only_under_the_reveal_basis(pool: PgPool) {
    let quoted = in_group("3kgroupaaaaa2", QUOTED_AUTHOR, "3kpostaaaaaa2");
    let anchor = in_group("3kgroupaaaaa2", AUTHOR, "3kpostaaaaaa3");
    let quoted_value =
        json!({"$type": "tools.umbrae.post", "text": "the quoted words", "createdAt": AT});
    let quoted_cid = store(&pool, &quoted, QUOTED_AUTHOR, &quoted_value).await;
    let version = store(&pool, &anchor, AUTHOR, &quoting(&quoted, &quoted_cid)).await;
    let subject = Subject::hidden(&anchor).unwrap();
    let team = Viewing {
        decode: true,
        now: Utc::now(),
    };
    let mut c = pool.acquire().await.unwrap();
    assert!(
        hidden_named(&mut c, None, &subject, team)
            .await
            .unwrap()
            .is_none(),
        "no basis in cairn's log"
    );

    EventFixture::new("modEventLabel", &TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    let refs = hidden_named(&mut c, None, &subject, team)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].uri, quoted);
    assert_eq!(refs[0].relation, "quote");
    assert_eq!(refs[0].cid, quoted_cid);
    assert_eq!(refs[0].versions, [version]);
    assert!(
        refs[0].html.contains("the quoted words"),
        "{}",
        refs[0].html
    );
    assert!(refs[0].html.contains(QUOTED_AUTHOR), "{}", refs[0].html);
    let page = HiddenNamedTemplate {
        title: "Quoted post",
        refs: &refs,
    }
    .render()
    .unwrap();
    assert!(page.contains("the quoted words"), "{page}");

    let off_team = Viewing {
        decode: false,
        ..team
    };
    assert!(
        hidden_named(&mut c, None, &subject, off_team)
            .await
            .unwrap()
            .is_none()
    );

    // A post quoting a hidden post in another Umbrae: Umbrae refuses the
    // version, so nothing is named. A quoted post cairn holds no copy of
    // (and cannot read here) shows as its link.
    let other = in_group("3kgroupbbbbb2", AUTHOR, "3kpostaaaaaa4");
    let elsewhere = in_group("3kgroupaaaaa2", AUTHOR, "3kpostaaaaaa5");
    store(&pool, &elsewhere, AUTHOR, &quoting(&other, &quoted_cid)).await;
    let s = Subject::hidden(&elsewhere).unwrap();
    assert!(
        hidden_named(&mut c, None, &s, team)
            .await
            .unwrap()
            .unwrap()
            .is_empty()
    );
    let unheld = in_group("3kgroupaaaaa2", QUOTED_AUTHOR, "3kpostaaaaaa6");
    let missing = in_group("3kgroupaaaaa2", AUTHOR, "3kpostaaaaaa7");
    store(&pool, &missing, AUTHOR, &quoting(&unheld, &quoted_cid)).await;
    let s = Subject::hidden(&missing).unwrap();
    let refs = hidden_named(&mut c, None, &s, team).await.unwrap().unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].uri, unheld);
    assert!(refs[0].html.is_empty());
}
