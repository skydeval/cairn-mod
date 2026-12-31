//! An Umbrae post's quoted Umbrae post on its subject screen: named as
//! Umbrae's rules read the quoting post, and shown only when a report opened
//! it too.

use serde_json::json;
use sqlx::PgPool;

use super::{Viewing, umbrae_named};
use crate::auth::roles::{Role, add_member};
use crate::model::opened::CLOSED_WORDS;
use crate::model::record::{check_version, encode_block, value_from_json};
use crate::model::subject::Subject;
use crate::ui::kryphocron_tests::file_report;

const OWNER: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const QUOTED_AUTHOR: &str = "did:plc:quotedzaaaaaaaaaaaaaaaaa";
const TRIAGE: &str = "did:plc:umbraenamedtriagezaaaaaa";
const AT: &str = "2026-11-15T10:00:00.000Z";

fn in_group(skey: &str, author: &str, rkey: &str) -> String {
    format!("at:space/{OWNER}/tools.umbrae.space/{skey}/{author}/tools.umbrae.post/{rkey}")
}

/// Store `value` as a version of the Umbrae post `uri` by `did`; its CID.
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

/// Closed, nothing; once a report opened the quoting post the quoted one is
/// named, but closed until a report opens it too, when its text shows from
/// the version cairn holds, its author its own (not the Umbrae's owner);
/// never to a member off the moderation team. A quote Umbrae refuses
/// (another Umbrae's post) is never named, and an open quoted post cairn
/// holds no copy of says so.
#[crate::testing::cairn_test]
async fn a_quoted_umbrae_post_is_judged_as_its_own_post(pool: PgPool) {
    let quoted = in_group("3kgroupaaaaa2", QUOTED_AUTHOR, "3kpostaaaaaa2");
    let anchor = in_group("3kgroupaaaaa2", AUTHOR, "3kpostaaaaaa3");
    let quoted_value =
        json!({"$type": "tools.umbrae.post", "text": "the quoted words", "createdAt": AT});
    let quoted_cid = store(&pool, &quoted, QUOTED_AUTHOR, &quoted_value).await;
    let version = store(&pool, &anchor, AUTHOR, &quoting(&quoted, &quoted_cid)).await;
    let subject = Subject::umbrae(&anchor).unwrap();
    add_member(&pool, TRIAGE, Role::Triage).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let team = Viewing::of(&mut c, TRIAGE).await.unwrap();
    assert!(team.team);
    file_report(&pool, AUTHOR).await;
    assert!(
        umbrae_named(&mut c, &subject, team)
            .await
            .unwrap()
            .is_none(),
        "a report on the account opens nothing"
    );

    file_report(&pool, &anchor).await;
    let refs = umbrae_named(&mut c, &subject, team).await.unwrap().unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].uri, quoted);
    assert_eq!(refs[0].relation, "quote");
    assert_eq!(refs[0].cid, quoted_cid);
    assert_eq!(refs[0].versions, [version]);
    assert!(
        !refs[0].html.contains("the quoted words"),
        "{}",
        refs[0].html
    );
    assert!(refs[0].html.contains(CLOSED_WORDS), "{}", refs[0].html);
    file_report(&pool, &quoted).await;
    let refs = umbrae_named(&mut c, &subject, team).await.unwrap().unwrap();
    assert!(
        refs[0].html.contains("the quoted words"),
        "{}",
        refs[0].html
    );
    assert!(refs[0].html.contains(QUOTED_AUTHOR), "{}", refs[0].html);

    let off_team = Viewing::of(&mut c, "did:plc:outsiderzaaaaaaaaaaaaaaa")
        .await
        .unwrap();
    assert!(
        umbrae_named(&mut c, &subject, off_team)
            .await
            .unwrap()
            .is_none()
    );

    // A post quoting an Umbrae post in another Umbrae: Umbrae refuses the
    // version, so nothing is named.
    let other = in_group("3kgroupbbbbb2", AUTHOR, "3kpostaaaaaa4");
    let elsewhere = in_group("3kgroupaaaaa2", AUTHOR, "3kpostaaaaaa5");
    store(&pool, &elsewhere, AUTHOR, &quoting(&other, &quoted_cid)).await;
    file_report(&pool, &elsewhere).await;
    let s = Subject::umbrae(&elsewhere).unwrap();
    assert!(
        umbrae_named(&mut c, &s, team)
            .await
            .unwrap()
            .unwrap()
            .is_empty()
    );
    let unheld = in_group("3kgroupaaaaa2", QUOTED_AUTHOR, "3kpostaaaaaa6");
    let missing = in_group("3kgroupaaaaa2", AUTHOR, "3kpostaaaaaa7");
    store(&pool, &missing, AUTHOR, &quoting(&unheld, &quoted_cid)).await;
    file_report(&pool, &missing).await;
    file_report(&pool, &unheld).await;
    let s = Subject::umbrae(&missing).unwrap();
    let refs = umbrae_named(&mut c, &s, team).await.unwrap().unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].uri, unheld);
    assert!(
        refs[0].html.contains("Not captured by cairn"),
        "{}",
        refs[0].html
    );
}
