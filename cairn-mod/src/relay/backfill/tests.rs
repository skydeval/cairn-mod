//! The relay-proof backfill against a PDS stub serving real signed CARs.
//!
//! One stub is both the PLC directory (the author's document, naming the
//! stub as `#atproto_pds` and the repo's key as `#atproto`) and the PDS
//! (`getRepoStatus`, `getLatestCommit`, `sync.getRecord`). Every invariant is
//! read back from the database or the stub's request log: the rows a run
//! changed or left alone, and the requests it sent or did not send.

use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use proto_blue::lex_data::Cid;
use serde_json::json;
use sqlx::PgPool;
use url::Url;

use super::*;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::SystemClock;
use crate::relay::chain::tid_at;
use crate::relay::frame::car;
use crate::relay::signed_repo::{AuthorKey, Block, Repo, SignedCommit};
use crate::relay::tests::{Capture, post};
use crate::testing::own_takedown_rule;
use crate::testing::{Reply, StubServer};

const DID: &str = "did:plc:backfillauthorzaaaaaaaaa";
const COLL: &str = "app.bsky.feed.post";
const RELAY: &str = "wss://relay-one.example";
const RS: &str = "/xrpc/com.atproto.sync.getRepoStatus";
const LC: &str = "/xrpc/com.atproto.sync.getLatestCommit";
const SGR: &str = "/xrpc/com.atproto.sync.getRecord";
const GR: &str = "/xrpc/com.atproto.repo.getRecord";

fn uri(rkey: &str) -> String {
    format!("at://{DID}/{COLL}/{rkey}")
}

fn path(rkey: &str) -> String {
    format!("{COLL}/{rkey}")
}

/// A rev `n` steps past an hour ago.
fn rev(n: i64) -> String {
    tid_at(Utc::now() - TimeDelta::hours(1) + TimeDelta::milliseconds(n))
}

struct Env {
    stub: StubServer,
    resolver: DidResolver,
    pds: PdsClient,
    repo: Repo,
}

impl Env {
    /// The stub serving [`DID`]'s document and an active repo.
    async fn start() -> Self {
        let stub = StubServer::start().await;
        let repo = Repo::for_did(DID);
        stub.script(
            "GET",
            &format!("/{DID}"),
            [Reply::json(200, &repo.document_with_pds(&stub.url()))],
        );
        let http = HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        });
        let resolver = DidResolver::with(
            http.clone(),
            Url::parse(&stub.url()).unwrap(),
            Arc::new(SystemClock),
        );
        let signer = ServiceSigner::new(
            "did:web:mod.example",
            Arc::new(SigningKey::from_bytes([0x42; 32])),
            Arc::new(SystemClock),
        );
        let env = Self {
            pds: PdsClient::new(http, signer, Arc::new(SystemClock), Default::default()),
            resolver,
            repo,
            stub,
        };
        env.active();
        env
    }

    /// `getRepoStatus` and `getLatestCommit` answer an active repo.
    fn active(&self) {
        self.stub.script(
            "GET",
            RS,
            [Reply::json(200, &json!({"did": DID, "active": true}))],
        );
        self.stub.script(
            "GET",
            LC,
            [Reply::json(
                200,
                &json!({"cid": "bafyreicommit", "rev": rev(0)}),
            )],
        );
    }

    /// `sync.getRecord` answers `car`.
    fn serve(&self, car: Vec<u8>) {
        self.stub.script(
            "GET",
            SGR,
            [Reply::status(200)
                .header("content-type", "application/vnd.ipld.car")
                .body(car)],
        );
    }

    fn sync_reads(&self) -> usize {
        self.stub.requests_to(SGR).len()
    }

    async fn run<O: OwnTakedownCheck>(&self, pool: &PgPool, own: &O) -> Vec<VersionResult> {
        super::run(pool, &self.resolver, &self.pds, own)
            .await
            .unwrap()
    }

    /// The stub PDS's URL, normalized as an outbox row stores it.
    fn host(&self) -> String {
        crate::config::normalize_url(&self.stub.url())
            .unwrap()
            .as_str()
            .to_owned()
    }
}

/// The CAR a PDS answers `sync.getRecord` of `rkey` with: the commit
/// (first root and first block), the nodes on the path, the record block.
fn sync_car(c: &SignedCommit, rkey: &str, record: Option<&Block>) -> Vec<u8> {
    let wanted = c.path_nodes(&path(rkey));
    let mut blocks = vec![(c.cid.clone(), c.block.clone())];
    blocks.extend(
        c.nodes
            .iter()
            .filter(|(cid, _)| wanted.contains(cid))
            .cloned(),
    );
    blocks.extend(record.cloned());
    car(std::slice::from_ref(&c.cid), &blocks)
}

/// `repo` creates `a` (text "a") and `b` (text "b"). Returns the commit and
/// `a`'s record block.
fn genuine(repo: &Repo, n: i64) -> (SignedCommit, Block) {
    let a = post("a");
    let b = post("b");
    let c = repo.commit(
        &rev(n),
        &[
            (Action::Create, path("a"), Some(a.0.clone())),
            (Action::Create, path("b"), Some(b.0.clone())),
        ],
        &[a.clone(), b],
    );
    (c, a)
}

/// A pre-verification relay version of `rkey` at `cid` (`not_checked`), its
/// pre-verification hosting row, and the URI's live state: current at `current`.
async fn seed(pool: &PgPool, rkey: &str, block: &Block, current: &Cid) {
    let (cid, bytes) = block;
    sqlx::query(
        "INSERT INTO subject_snapshot
             (uri, did, cid, value_cbor, source, cid_source, provenance, source_relay,
              fetched_at, observed_at, commit_proof, commit_proof_reason)
         VALUES ($1, $2, $3, $4, 'relay', 'given', 'source_asserted', $5,
                 clock_timestamp(), clock_timestamp(), 'unverified', 'not_checked')",
    )
    .bind(uri(rkey))
    .bind(DID)
    .bind(cid.to_string_base32())
    .bind(bytes)
    .bind(RELAY)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hosting_event (did, uri, kind, op, cid, rev, relay, seq, received_at,
                                    verification, evidence_at)
         VALUES ($1, $2, 'record', 'create', $3, $4, $5, 1, clock_timestamp(), 'not_checked',
                 clock_timestamp())",
    )
    .bind(DID)
    .bind(uri(rkey))
    .bind(cid.to_string_base32())
    .bind(rev(-1000))
    .bind(RELAY)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did, current_cid, state_at, checked_at, source)
         VALUES ($1, $2, $3, clock_timestamp(), clock_timestamp(), 'pds')
         ON CONFLICT (uri) DO UPDATE SET current_cid = EXCLUDED.current_cid",
    )
    .bind(uri(rkey))
    .bind(DID)
    .bind(current.to_string_base32())
    .execute(pool)
    .await
    .unwrap();
}

/// Everything the backfill must never change: hosting rows, live state,
/// deletion and takedown facts, report rows, gaps, chains, parked bundles,
/// and every version column but `commit_proof*`.
async fn untouchable(pool: &PgPool) -> Vec<String> {
    let mut out = Vec::new();
    for table in [
        "hosting_event",
        "subject_record_state",
        "enforcement_outbox",
        "report_snapshot",
        "relay_gap",
        "relay_chain",
        "relay_pending_verification",
    ] {
        let sql = format!(
            "SELECT coalesce(string_agg(t::text, '|' ORDER BY t::text), '') FROM {table} t"
        );
        out.push(sqlx::query_scalar(&sql).fetch_one(pool).await.unwrap());
    }
    out.push(
        sqlx::query_scalar(
            "SELECT coalesce(string_agg((uri, did, cid, value_cbor, source, cid_source, provenance,
                                         e5_fallback, source_relay, fetched_at, indexed_at,
                                         observed_at)::text, '|' ORDER BY uri, cid), '')
             FROM subject_snapshot",
        )
        .fetch_one(pool)
        .await
        .unwrap(),
    );
    out
}

type ProofCols = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

async fn proof_cols(pool: &PgPool, rkey: &str, cid: &Cid) -> ProofCols {
    sqlx::query_as(
        "SELECT commit_proof, commit_proof_reason, commit_proof_rev, commit_proof_cid
         FROM subject_snapshot WHERE uri = $1 AND cid = $2",
    )
    .bind(uri(rkey))
    .bind(cid.to_string_base32())
    .fetch_one(pool)
    .await
    .unwrap()
}

fn not_checked() -> ProofCols {
    (
        Some("unverified".into()),
        Some("not_checked".into()),
        None,
        None,
    )
}

async fn proof_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM relay_proof")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[crate::testing::cairn_test]
async fn a_current_version_is_raised_with_a_proof_row_and_nothing_else_changes(pool: PgPool) {
    let env = Env::start().await;
    let (commit, a) = genuine(&env.repo, 1);
    seed(&pool, "a", &a, &a.0).await;
    env.serve(sync_car(&commit, "a", Some(&a)));
    let before = untouchable(&pool).await;

    let cap = Capture::default();
    let results = {
        let _guard = cap.install();
        env.run(&pool, &own_takedown_rule()).await
    };
    assert_eq!(
        results,
        vec![VersionResult {
            uri: uri("a"),
            cid: a.0.to_string_base32(),
            outcome: Outcome::Verified { proof_kept: true },
        }]
    );
    assert_eq!(
        proof_cols(&pool, "a", &a.0).await,
        (
            Some("verified".into()),
            None,
            Some(commit.rev.clone()),
            Some(commit.cid.to_string_base32())
        )
    );

    // The proof row: the backfill's source and the PDS as its host, the
    // commit and the visited nodes only, re-checkable on its own.
    let (source, host, key, commit_cid, prev, blocks): (
        String,
        String,
        String,
        String,
        String,
        Vec<u8>,
    ) = sqlx::query_as(
        "SELECT proof_source, proof_host, key, commit_cid, rev, blocks FROM relay_proof
         WHERE uri = $1 AND cid = $2",
    )
    .bind(uri("a"))
    .bind(a.0.to_string_base32())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(source, "pds_sync_get_record");
    assert_eq!(host, Url::parse(&env.stub.url()).unwrap().as_str());
    assert_eq!(key, env.repo.key().multibase());
    assert_eq!(commit_cid, commit.cid.to_string_base32());
    assert_eq!(prev, commit.rev);
    let mut index = CarIndex::new(&blocks);
    let kept = verify::check_commit(&mut index, FrameKind::Proof { did: DID }).unwrap();
    assert!(matches!(
        verify::verify_with_key(&kept, Some(&key)),
        KeyCheck::Verified { .. }
    ));
    assert_eq!(
        Lookup::new()
            .find(&mut index, &kept.data, path("a").as_bytes())
            .outcome,
        Ok(verify::Found::Present(a.0.clone()))
    );
    assert!(index.block(&a.0).is_none(), "never the record block");

    // Nothing else changed.
    assert_eq!(untouchable(&pool).await, before);

    // The PDS-read order: the account check, then sync.getRecord; never
    // repo.getRecord.
    let paths: Vec<String> = env
        .stub
        .requests()
        .into_iter()
        .map(|r| r.path)
        .filter(|p| p.starts_with("/xrpc/"))
        .collect();
    assert_eq!(paths, [RS, LC, SGR]);
    let sgr = &env.stub.requests_to(SGR)[0];
    assert_eq!(sgr.query_param("did").as_deref(), Some(DID));
    assert_eq!(sgr.query_param("collection").as_deref(), Some(COLL));
    assert_eq!(sgr.query_param("rkey").as_deref(), Some("a"));
    assert!(env.stub.requests_to(GR).is_empty());

    // Logged per version.
    let logged = cap.text();
    assert!(logged.contains("relay_proof_backfill"), "{logged}");
    assert!(logged.contains(&uri("a")), "{logged}");

    // Re-running is idempotent: nothing left to read, nothing sent,
    // nothing written.
    let proved_at: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT commit_proof_at FROM subject_snapshot WHERE uri = $1")
            .bind(uri("a"))
            .fetch_one(&pool)
            .await
            .unwrap();
    let sent = env.stub.requests().len();
    assert!(env.run(&pool, &own_takedown_rule()).await.is_empty());
    assert_eq!(env.stub.requests().len(), sent, "a re-run sends nothing");
    assert_eq!(proof_rows(&pool).await, 1);
    let again: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT commit_proof_at FROM subject_snapshot WHERE uri = $1")
            .bind(uri("a"))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(again, proved_at);
    assert_eq!(untouchable(&pool).await, before);
}

#[crate::testing::cairn_test]
async fn a_version_no_longer_current_is_never_read(pool: PgPool) {
    let env = Env::start().await;
    let (commit, a) = genuine(&env.repo, 1);
    // The URI's current version is another one.
    let newer = post("a, edited");
    seed(&pool, "a", &a, &newer.0).await;
    env.serve(sync_car(&commit, "a", Some(&a)));
    let before = untouchable(&pool).await;
    assert!(env.run(&pool, &own_takedown_rule()).await.is_empty());
    assert!(env.stub.requests().is_empty(), "no document, no PDS read");
    assert_eq!(proof_cols(&pool, "a", &a.0).await, not_checked());
    assert_eq!(proof_rows(&pool).await, 0);
    assert_eq!(untouchable(&pool).await, before);
}

#[crate::testing::cairn_test]
async fn a_car_that_proves_nothing_changes_nothing(pool: PgPool) {
    let env = Env::start().await;
    let (commit, a) = genuine(&env.repo, 1);
    seed(&pool, "a", &a, &a.0).await;

    // Another author's genuine commit holding the same record at the path.
    let other = Repo::for_did("did:plc:someoneelsezaaaaaaaaaaaa");
    let wrong_did = other.commit(
        &rev(2),
        &[(Action::Create, path("a"), Some(a.0.clone()))],
        std::slice::from_ref(&a),
    );
    // The author's key, another CID at the path.
    let forked = Repo::for_did(DID);
    let elsewhere = post("not a");
    let other_cid = forked.commit(
        &rev(3),
        &[(Action::Create, path("a"), Some(elsewhere.0.clone()))],
        &[elsewhere],
    );
    // The author's key, a tree without the path (another record's CAR).
    let without = Repo::for_did(DID);
    let b = post("b");
    let lacks_a = without.commit(
        &rev(4),
        &[(Action::Create, path("b"), Some(b.0.clone()))],
        std::slice::from_ref(&b),
    );

    let cases: Vec<(&str, Vec<u8>, Outcome)> = vec![
        (
            "wrong did",
            sync_car(&wrong_did, "a", Some(&a)),
            Outcome::Unproved(Class::FrameMismatch),
        ),
        (
            "bad signature",
            sync_car(&commit.clone().flipped_sig(), "a", Some(&a)),
            Outcome::Unproved(Class::BadSignature),
        ),
        (
            "another key",
            sync_car(
                &commit.clone().signed_by(&AuthorKey::k256(9)),
                "a",
                Some(&a),
            ),
            Outcome::Unproved(Class::BadSignature),
        ),
        (
            "another CID at the path",
            sync_car(&other_cid, "a", Some(&a)),
            Outcome::Unproved(Class::MstMismatch),
        ),
        (
            "mismatched path",
            sync_car(&lacks_a, "b", Some(&b)),
            Outcome::Unproved(Class::MstMismatch),
        ),
        (
            "no path nodes",
            car(
                std::slice::from_ref(&commit.cid),
                &[(commit.cid.clone(), commit.block.clone())],
            ),
            Outcome::Unproved(Class::MstIncomplete),
        ),
        (
            "not a CAR",
            b"not a car".to_vec(),
            Outcome::Unproved(Class::CommitMissing),
        ),
    ];
    let before = untouchable(&pool).await;
    for (what, bytes, want) in cases {
        env.serve(bytes);
        let sent = env.sync_reads();
        let results = env.run(&pool, &own_takedown_rule()).await;
        assert_eq!(results.len(), 1, "{what}");
        assert_eq!(results[0].outcome, want, "{what}");
        assert_eq!(env.sync_reads(), sent + 1, "{what}: read");
        assert_eq!(proof_cols(&pool, "a", &a.0).await, not_checked(), "{what}");
        assert_eq!(proof_rows(&pool).await, 0, "{what}");
        assert_eq!(untouchable(&pool).await, before, "{what}");
    }

    // A not-found (the record taken down or deleted, or never there) is a
    // failed read: it proves nothing and judges nothing.
    env.stub.script(
        "GET",
        SGR,
        [Reply::xrpc_error(
            400,
            "RecordNotFound",
            "Could not find record",
        )],
    );
    let results = env.run(&pool, &own_takedown_rule()).await;
    assert_eq!(results[0].outcome, Outcome::ReadFailed);
    assert_eq!(proof_cols(&pool, "a", &a.0).await, not_checked());
    assert_eq!(untouchable(&pool).await, before);

    // The genuine CAR proves it, so the cases above failed on their own.
    env.serve(sync_car(&commit, "a", Some(&a)));
    let results = env.run(&pool, &own_takedown_rule()).await;
    assert_eq!(results[0].outcome, Outcome::Verified { proof_kept: true });
}

#[crate::testing::cairn_test]
async fn an_inactive_or_missing_repo_sends_no_sync_get_record(pool: PgPool) {
    let env = Env::start().await;
    let (commit, a) = genuine(&env.repo, 1);
    seed(&pool, "a", &a, &a.0).await;
    // A genuine CAR is served throughout: had it been read, it would prove.
    env.serve(sync_car(&commit, "a", Some(&a)));
    let status = |active: bool, s: Option<&str>| {
        let mut v = json!({"did": DID, "active": active});
        if let Some(s) = s {
            v["status"] = s.into();
        }
        Reply::json(200, &v)
    };
    let commit_ok = || Reply::json(200, &json!({"cid": "bafyreicommit", "rev": rev(0)}));
    let cases: Vec<(&str, Reply, Reply, Outcome)> = vec![
        (
            "takendown",
            status(false, Some("takendown")),
            commit_ok(),
            Outcome::AccountInactive(AccountState::Takendown),
        ),
        (
            "deactivated",
            status(false, Some("deactivated")),
            commit_ok(),
            Outcome::AccountInactive(AccountState::Deactivated),
        ),
        (
            "missing",
            Reply::xrpc_error(400, "RepoNotFound", "Could not find repo"),
            commit_ok(),
            Outcome::AccountInactive(AccountState::Gone),
        ),
        (
            "suspended",
            status(false, Some("suspended")),
            commit_ok(),
            Outcome::AccountCheckFailed,
        ),
        (
            "latest commit: takendown",
            status(true, None),
            Reply::xrpc_error(400, "RepoTakendown", "Repo has been takendown"),
            Outcome::AccountInactive(AccountState::Takendown),
        ),
        (
            "latest commit: deactivated",
            status(true, None),
            Reply::xrpc_error(400, "RepoDeactivated", "Repo has been deactivated"),
            Outcome::AccountInactive(AccountState::Deactivated),
        ),
        (
            "latest commit: missing",
            status(true, None),
            Reply::xrpc_error(400, "RepoNotFound", "Could not find repo"),
            Outcome::AccountInactive(AccountState::Gone),
        ),
    ];
    let before = untouchable(&pool).await;
    for (what, step1, step2, want) in cases {
        env.stub.script("GET", RS, [step1]);
        env.stub.script("GET", LC, [step2]);
        let results = env.run(&pool, &own_takedown_rule()).await;
        assert_eq!(results.len(), 1, "{what}");
        assert_eq!(results[0].outcome, want, "{what}");
        assert_eq!(env.sync_reads(), 0, "{what}: no sync.getRecord");
        assert!(env.stub.requests_to(GR).is_empty(), "{what}");
        assert_eq!(proof_cols(&pool, "a", &a.0).await, not_checked(), "{what}");
        assert_eq!(proof_rows(&pool).await, 0, "{what}");
        assert_eq!(untouchable(&pool).await, before, "{what}");
    }
    // `getLatestCommit` is sent only after an active `getRepoStatus`.
    assert_eq!(env.stub.requests_to(LC).len(), 3);
}

#[crate::testing::cairn_test]
async fn an_answer_under_cairns_own_takedown_changes_nothing(pool: PgPool) {
    let env = Env::start().await;
    let (commit, a) = genuine(&env.repo, 1);
    seed(&pool, "a", &a, &a.0).await;
    env.serve(sync_car(&commit, "a", Some(&a)));
    let own = own_takedown_rule();
    let insert = |kind: &'static str, row_uri: Option<String>, target_url: String| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO enforcement_outbox (kind, target_did, target_url, did, uri, ref, applied,
                                                 created_at, updated_at)
                 VALUES ($1, 'did:web:' || md5($4), $4, $2, $3, 'r', true,
                         clock_timestamp(), clock_timestamp())
                 RETURNING id",
            )
            .bind(kind)
            .bind(DID)
            .bind(row_uri)
            .bind(target_url)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    // A row for another host does not hold the rule for this read.
    let elsewhere = insert("account", None, "https://elsewhere.example".to_owned()).await;
    for (kind, row_uri) in [("record", Some(uri("a"))), ("account", None)] {
        let id = insert(kind, row_uri, env.host()).await;
        let before = untouchable(&pool).await;
        let sent = env.sync_reads();
        let results = env.run(&pool, &own).await;
        assert_eq!(results[0].outcome, Outcome::OwnTakedown, "{kind}");
        assert_eq!(env.sync_reads(), sent + 1, "{kind}: the read was made");
        assert_eq!(proof_cols(&pool, "a", &a.0).await, not_checked(), "{kind}");
        assert_eq!(proof_rows(&pool).await, 0, "{kind}");
        assert_eq!(untouchable(&pool).await, before, "{kind}");
        sqlx::query("DELETE FROM enforcement_outbox WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }
    // With the rule no longer holding (only the other host's row is left),
    // the same answer proves the version.
    let left: i64 = sqlx::query_scalar("SELECT id FROM enforcement_outbox")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, elsewhere);
    let results = env.run(&pool, &own).await;
    assert_eq!(results[0].outcome, Outcome::Verified { proof_kept: true });
    assert_eq!(proof_rows(&pool).await, 1);
}

#[crate::testing::cairn_test]
async fn an_unreachable_document_proves_nothing(pool: PgPool) {
    let env = Env::start().await;
    let (commit, a) = genuine(&env.repo, 1);
    seed(&pool, "a", &a, &a.0).await;
    env.serve(sync_car(&commit, "a", Some(&a)));
    env.stub
        .script("GET", &format!("/{DID}"), [Reply::status(502)]);
    let before = untouchable(&pool).await;
    let results = env.run(&pool, &own_takedown_rule()).await;
    assert_eq!(results[0].outcome, Outcome::IdentityUnavailable);
    assert!(env.stub.requests_to(RS).is_empty());
    assert_eq!(env.sync_reads(), 0);
    assert_eq!(proof_cols(&pool, "a", &a.0).await, not_checked());
    assert_eq!(untouchable(&pool).await, before);
}
