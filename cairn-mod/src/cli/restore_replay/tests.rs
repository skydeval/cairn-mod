//! The replay's plan (each pass's rules), its `emitEvent` bodies, its gate,
//! and its calls over XRPC as a moderator against stub servers.

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap as AxumHeaders;
use axum::routing::{get, post};
use chrono::TimeDelta;
use sqlx::PgPool;

use super::*;
use crate::clients::http::FetchPolicy;

const ACCT: &str = "did:plc:replayaccountzaaaaaaaaaa";
const POST: &str = "at://did:plc:replayaccountzaaaaaaaaaa/app.bsky.feed.post/3kreplay";

fn t0() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-08T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn at(hours: i64) -> DateTime<Utc> {
    t0() + TimeDelta::hours(hours)
}

fn rfc(t: DateTime<Utc>) -> String {
    t.to_rfc3339()
}

fn record(subject: &str) -> TeamRecord {
    TeamRecord {
        subject: subject.to_owned(),
        cid: None,
        taken_down: false,
        until: None,
        permanent: false,
        taken_down_after_backup: false,
        suspension_start: None,
        labels: Vec::new(),
    }
}

fn facts(record: TeamRecord, current: Current, on_target: bool, removed: bool) -> Facts {
    Facts {
        record,
        current,
        on_target,
        removed,
    }
}

fn taken(end: End) -> Current {
    Current {
        takedown: Some(end),
        ..Current::default()
    }
}

fn actions(p: &Plan) -> Vec<(Stage, &str, Action)> {
    p.steps
        .iter()
        .map(|s| (s.stage, s.subject.as_str(), s.action.clone()))
        .collect()
}

fn takedown(hours: Option<u32>) -> Action {
    Action::Takedown { hours }
}

fn is_comment(a: &Action) -> bool {
    matches!(a, Action::Comment { .. })
}

#[test]
fn remaining_hours_round_up_to_at_least_one_and_a_passed_end_is_none() {
    assert_eq!(hours_until(t0() + TimeDelta::minutes(5), t0()), Some(1));
    assert_eq!(hours_until(t0() + TimeDelta::minutes(61), t0()), Some(2));
    assert_eq!(hours_until(at(3), t0()), Some(3));
    assert_eq!(hours_until(t0(), t0()), None);
    assert_eq!(hours_until(at(-1), t0()), None);
}

/// Takedowns pass: a subject taken down at its end and not now is taken
/// down with the remaining duration (none if permanent); an end already
/// passed counts as reversed, so a subject still taken down is reversed.
#[test]
fn the_takedowns_pass_reissues_with_the_remaining_duration() {
    let timed = TeamRecord {
        taken_down: true,
        until: Some(rfc(t0() + TimeDelta::minutes(150))),
        ..record("did:plc:timedzaaaaaaaaaaaaaaaaaa")
    };
    let permanent = TeamRecord {
        taken_down: true,
        permanent: true,
        ..record(POST)
    };
    let passed = TeamRecord {
        taken_down: true,
        until: Some(rfc(at(-2))),
        ..record("did:plc:passedzaaaaaaaaaaaaaaaaa")
    };
    let p = plan(
        &[
            facts(timed, Current::default(), false, false),
            facts(permanent, Current::default(), true, false),
            facts(passed, taken(End::Until(at(5))), false, false),
        ],
        t0(),
    )
    .unwrap();
    assert_eq!(
        actions(&p),
        vec![
            (
                Stage::Takedowns,
                "did:plc:timedzaaaaaaaaaaaaaaaaaa",
                takedown(Some(3))
            ),
            (Stage::Takedowns, POST, takedown(None)),
            (
                Stage::Reversals,
                "did:plc:passedzaaaaaaaaaaaaaaaaa",
                Action::Reverse
            ),
        ]
    );
    assert!(p.notes.is_empty());
}

/// An account on a target that prism removed is taken down without a
/// duration; a timed intended end becomes a sticky comment (by hand).
#[test]
fn a_removed_account_on_a_target_is_taken_down_without_a_duration() {
    let r = TeamRecord {
        taken_down: true,
        until: Some(rfc(at(48))),
        ..record(ACCT)
    };
    let p = plan(&[facts(r.clone(), Current::default(), true, true)], t0()).unwrap();
    let a = actions(&p);
    assert_eq!(a.len(), 2);
    assert_eq!(a[0], (Stage::Takedowns, ACCT, takedown(None)));
    assert!(is_comment(&a[1].2));
    // Not on a target (label-only), the same account keeps its duration.
    let p = plan(&[facts(r, Current::default(), false, true)], t0()).unwrap();
    assert_eq!(
        actions(&p),
        vec![(Stage::Takedowns, ACCT, takedown(Some(48)))]
    );
}

/// A subject reversed at its end whose takedown was made after the backup,
/// on a target and not taken down now, is taken down (so a row exists) and
/// then reversed: an account with a duration of 1 h unless prism removed
/// it, a record without one. Off a target, nothing.
#[test]
fn a_reversed_subject_taken_down_after_the_backup_gets_a_row_then_its_reversal() {
    let rec = |s: &str| TeamRecord {
        taken_down_after_backup: true,
        ..record(s)
    };
    let p = plan(
        &[
            facts(rec(ACCT), Current::default(), true, false),
            facts(
                rec("did:plc:removedzaaaaaaaaaaaaaaaa"),
                Current::default(),
                true,
                true,
            ),
            facts(rec(POST), Current::default(), true, false),
            facts(
                rec("did:plc:elsewherezaaaaaaaaaaaaaa"),
                Current::default(),
                false,
                false,
            ),
        ],
        t0(),
    )
    .unwrap();
    assert_eq!(
        actions(&p),
        vec![
            (Stage::Takedowns, ACCT, takedown(Some(1))),
            (
                Stage::Takedowns,
                "did:plc:removedzaaaaaaaaaaaaaaaa",
                takedown(None)
            ),
            (Stage::Takedowns, POST, takedown(None)),
            (Stage::Reversals, ACCT, Action::Reverse),
            (
                Stage::Reversals,
                "did:plc:removedzaaaaaaaaaaaaaaaa",
                Action::Reverse
            ),
            (Stage::Reversals, POST, Action::Reverse),
        ]
    );
}

/// Once an earlier run sent the replay's reversal of such a subject,
/// a re-run neither takes it down nor reverses it again (an account and a
/// record alike). A run stopped between the takedown and the reversal
/// leaves it taken down: the re-run sends only the reversal.
#[test]
fn a_rerun_does_not_take_down_and_reverse_a_subject_again() {
    let rec = |s: &str| TeamRecord {
        taken_down_after_backup: true,
        ..record(s)
    };
    let reversed = Current {
        replay_reversed: true,
        ..Current::default()
    };
    let p = plan(
        &[
            facts(rec(ACCT), reversed.clone(), true, false),
            facts(rec(POST), reversed, true, false),
        ],
        t0(),
    )
    .unwrap();
    assert_eq!(p.steps, Vec::new());
    // Stopped after the takedowns: only the reversals are left.
    let p = plan(
        &[
            facts(rec(ACCT), taken(End::Until(at(1))), true, false),
            facts(rec(POST), taken(End::Permanent), true, false),
        ],
        t0(),
    )
    .unwrap();
    assert_eq!(
        actions(&p),
        vec![
            (Stage::Reversals, ACCT, Action::Reverse),
            (Stage::Reversals, POST, Action::Reverse),
        ]
    );
}

/// A subject taken down at its end is never reversed in the reversals
/// pass; one taken down now with the same end gets no step at all.
#[test]
fn a_subject_taken_down_at_its_end_with_the_same_end_is_left_alone() {
    let r = TeamRecord {
        taken_down: true,
        until: Some(rfc(at(10))),
        taken_down_after_backup: true,
        ..record(POST)
    };
    let current = taken(End::Until(at(10) + TimeDelta::minutes(20)));
    let p = plan(&[facts(r, current, true, false)], t0()).unwrap();
    assert_eq!(p.steps, Vec::new());
}

/// Ends pass: a different end is a reversal and an immediate re-takedown;
/// the account exception (permanent now, timed at its end, on a target)
/// leaves it permanent with a by-hand comment; a timed account that prism
/// removed is re-taken down without a duration.
#[test]
fn the_ends_pass_fixes_a_changed_end_and_keeps_the_account_exception() {
    let timed = |s: &str, h: i64| TeamRecord {
        taken_down: true,
        until: Some(rfc(at(h))),
        ..record(s)
    };
    let made_permanent = TeamRecord {
        taken_down: true,
        permanent: true,
        ..record("did:plc:madepermanentzaaaaaaaaaa")
    };
    let p = plan(
        &[
            facts(timed(POST, 5), taken(End::Until(at(30))), true, false),
            facts(made_permanent, taken(End::Until(at(30))), false, false),
            facts(timed(ACCT, 6), taken(End::Permanent), true, false),
            facts(
                timed("did:plc:removedzaaaaaaaaaaaaaaaa", 6),
                taken(End::Until(at(6))),
                true,
                true,
            ),
        ],
        t0(),
    )
    .unwrap();
    let a = actions(&p);
    assert_eq!(a[0], (Stage::Ends, POST, Action::Reverse));
    assert_eq!(a[1], (Stage::Ends, POST, takedown(Some(5))));
    assert_eq!(
        a[2],
        (
            Stage::Ends,
            "did:plc:madepermanentzaaaaaaaaaa",
            Action::Reverse
        )
    );
    assert_eq!(
        a[3],
        (
            Stage::Ends,
            "did:plc:madepermanentzaaaaaaaaaa",
            takedown(None)
        )
    );
    assert_eq!(a[4].1, ACCT);
    assert!(is_comment(&a[4].2), "left permanent: {:?}", a[4]);
    assert_eq!(
        a[5],
        (
            Stage::Ends,
            "did:plc:removedzaaaaaaaaaaaaaaaa",
            Action::Reverse
        )
    );
    assert_eq!(
        a[6],
        (
            Stage::Ends,
            "did:plc:removedzaaaaaaaaaaaaaaaa",
            takedown(None)
        )
    );
    assert!(is_comment(&a[7].2));
    assert_eq!(a.len(), 8);
    assert!(
        !a.iter()
            .any(|(_, s, x)| *s == ACCT && *x == Action::Reverse),
        "the exception never reverses"
    );
}

/// Other labels: a value present at its end and absent now is added with
/// its remaining expiry; one absent (or expired) at its end and present now
/// is negated; an unchanged one gets no step; `!takedown` and `!suspend`
/// are never sent as labels.
#[test]
fn the_labels_pass_brings_each_value_to_its_final_state() {
    let label = |val: &str, present: bool, exp: Option<i64>| LabelFinal {
        val: val.to_owned(),
        present,
        exp: exp.map(|h| rfc(at(h))),
    };
    let r = TeamRecord {
        labels: vec![
            label("spam", true, Some(4)),
            label("rude", true, None),
            label("gone", false, None),
            label("expired", true, Some(-1)),
            label("same", true, None),
            label("!takedown", true, None),
        ],
        ..record(POST)
    };
    let current = Current {
        labels: BTreeMap::from([
            ("gone".to_owned(), None),
            ("expired".to_owned(), None),
            ("same".to_owned(), None),
        ]),
        ..Current::default()
    };
    let p = plan(&[facts(r, current, false, false)], t0()).unwrap();
    assert_eq!(
        actions(&p),
        vec![
            (
                Stage::Labels,
                POST,
                Action::Label {
                    create: vec!["rude".into()],
                    negate: vec![],
                    hours: None
                }
            ),
            (
                Stage::Labels,
                POST,
                Action::Label {
                    create: vec!["spam".into()],
                    negate: vec![],
                    hours: Some(4)
                }
            ),
            (
                Stage::Labels,
                POST,
                Action::Label {
                    create: vec![],
                    negate: vec!["gone".into(), "expired".into()],
                    hours: None
                }
            ),
        ]
    );
    assert_eq!(p.notes.len(), 1, "{:?}", p.notes);
}

/// The passes run in the runbook's order whatever the input order: every
/// takedown before any reversal, the ends after both, labels last.
#[test]
fn every_takedown_comes_before_any_reversal_and_the_ends_after_both() {
    let label = TeamRecord {
        labels: vec![LabelFinal {
            val: "spam".into(),
            present: true,
            exp: None,
        }],
        ..record("did:plc:firstzaaaaaaaaaaaaaaaaaa")
    };
    let reversed = record("did:plc:secondzaaaaaaaaaaaaaaaaa");
    let ended = TeamRecord {
        taken_down: true,
        until: Some(rfc(at(2))),
        ..record("did:plc:thirdzaaaaaaaaaaaaaaaaaa")
    };
    let down = TeamRecord {
        taken_down: true,
        permanent: true,
        ..record("did:plc:fourthzaaaaaaaaaaaaaaaaa")
    };
    let p = plan(
        &[
            facts(label, Current::default(), false, false),
            facts(reversed, taken(End::Permanent), false, false),
            facts(ended, taken(End::Permanent), false, false),
            facts(down, Current::default(), false, false),
        ],
        t0(),
    )
    .unwrap();
    let stages: Vec<Stage> = p.steps.iter().map(|s| s.stage).collect();
    let mut sorted = stages.clone();
    sorted.sort();
    assert_eq!(stages, sorted);
    assert_eq!(
        stages,
        vec![
            Stage::Takedowns,
            Stage::Reversals,
            Stage::Ends,
            Stage::Ends,
            Stage::Labels
        ]
    );
}

#[test]
fn an_unknown_end_is_permanent_and_listed_and_bad_input_is_refused() {
    let r = TeamRecord {
        taken_down: true,
        ..record(ACCT)
    };
    let p = plan(&[facts(r, Current::default(), false, false)], t0()).unwrap();
    assert_eq!(p.steps[0].action, takedown(None));
    assert_eq!(p.notes.len(), 1);
    assert!(render(&p).starts_with("confirm: "));

    let both = TeamRecord {
        taken_down: true,
        permanent: true,
        until: Some(rfc(at(1))),
        ..record(ACCT)
    };
    assert!(plan(&[facts(both, Current::default(), false, false)], t0()).is_err());
    let bad = TeamRecord {
        taken_down: true,
        until: Some("next tuesday".into()),
        ..record(ACCT)
    };
    assert!(plan(&[facts(bad, Current::default(), false, false)], t0()).is_err());
}

#[test]
fn the_export_reads_removal_from_the_latest_row_unless_states_are_given() {
    let row = |val: &str, neg: bool, seq: i64| ExportLabel {
        src: None,
        uri: ACCT.into(),
        cid: None,
        val: val.into(),
        neg,
        seq,
    };
    let mut e = PrismExport {
        labels: vec![row("!takedown", false, 3), row("!suspend", false, 9)],
        ..PrismExport::default()
    };
    assert!(e.removed(ACCT));
    e.labels.push(row("!takedown", true, 7));
    assert!(!e.removed(ACCT), "negated later");
    assert!(!e.removed("did:plc:otherzaaaaaaaaaaaaaaaaaa"));
    e.takedown_states = Some(BTreeMap::from([(ACCT.to_owned(), "abandoned".to_owned())]));
    assert!(e.removed(ACCT), "prism's state decides");
    e.takedown_states = Some(BTreeMap::new());
    e.labels = vec![row("!takedown", false, 3)];
    assert!(!e.removed(ACCT), "no state row: not removed");
}

#[test]
fn emit_bodies_name_the_subject_and_the_moderator_and_carry_durations() {
    let step = |subject: &str, action| Step::new(Stage::Takedowns, subject, action, "");
    let b = emit_body(
        &step(ACCT, takedown(Some(3))),
        None,
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();
    assert_eq!(b["subject"], json!({"$type": REPO_REF, "did": ACCT}));
    assert_eq!(
        b["event"]["$type"],
        json!(format!("{DEFS}#modEventTakedown"))
    );
    assert_eq!(b["event"]["durationInHours"], json!(3));
    assert_eq!(b["createdBy"], json!("did:plc:modzaaaaaaaaaaaaaaaaaaaa"));
    let b = emit_body(
        &step(POST, takedown(None)),
        Some("bafycid"),
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();
    assert_eq!(
        b["subject"],
        json!({"$type": STRONG_REF, "uri": POST, "cid": "bafycid"})
    );
    assert!(b["event"].get("durationInHours").is_none());
    assert!(
        emit_body(
            &step(POST, Action::Reverse),
            None,
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa"
        )
        .is_err()
    );
    let b = emit_body(
        &step(
            ACCT,
            Action::Comment {
                text: "note".into(),
            },
        ),
        None,
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();
    assert_eq!(b["event"]["sticky"], json!(true));
    let b = emit_body(
        &step(
            ACCT,
            Action::Label {
                create: vec!["spam".into()],
                negate: vec!["rude".into()],
                hours: Some(2),
            },
        ),
        None,
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();
    assert_eq!(b["event"]["createLabelVals"], json!(["spam"]));
    assert_eq!(b["event"]["negateLabelVals"], json!(["rude"]));
    assert_eq!(b["event"]["durationInHours"], json!(2));
}

/// The gate: refused before `restored`, refused while labels are held, open
/// after `release-labels`, closed again after `restore-done`. The clock is
/// the database's.
#[crate::testing::cairn_test]
async fn the_replay_runs_only_between_release_labels_and_restore_done(pool: PgPool) {
    use crate::outbox::restore;
    let g = replay_gate(&pool).await.unwrap();
    assert!(gate_refusal(&g).unwrap().contains("no restore hold"));
    restore::restored(&pool, &[], false).await.unwrap();
    let g = replay_gate(&pool).await.unwrap();
    assert!(gate_refusal(&g).unwrap().contains("release-labels"));
    restore::release_labels(&pool).await.unwrap();
    let g = replay_gate(&pool).await.unwrap();
    assert_eq!(gate_refusal(&g), None);
    let db: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!((db - g.now).num_seconds().abs() < 5);
    restore::restore_done(&pool).await.unwrap();
    let g = replay_gate(&pool).await.unwrap();
    assert!(gate_refusal(&g).is_some());
}

// ---------------------------------------------------------------------------
// Over XRPC, against stubs
// ---------------------------------------------------------------------------

const CAIRN_DID: &str = "did:web:cairn.test";
const MOD_DID: &str = "did:plc:moderatoraaaazaaaaaaaaaa";

#[derive(Default)]
struct Seen {
    /// `(aud, lxm)` of every token minted.
    minted: Vec<(String, String)>,
    /// `(nsid, Authorization, body)` of every call cairn got.
    calls: Vec<(String, String, Value)>,
}

type Shared = Arc<Mutex<Seen>>;

fn auth(h: &AxumHeaders) -> String {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

async fn stub(seen: Shared) -> Url {
    let app = axum::Router::new()
        .route(
            "/xrpc/com.atproto.server.createSession",
            post(|Json(b): Json<Value>| async move {
                assert_eq!(b["identifier"], json!(MOD_DID));
                Json(json!({"accessJwt": "access", "refreshJwt": "r", "did": MOD_DID}))
            }),
        )
        .route(
            "/xrpc/com.atproto.server.getServiceAuth",
            get(
                |State(s): State<Shared>,
                 h: AxumHeaders,
                 Query(q): Query<BTreeMap<String, String>>| async move {
                    assert_eq!(auth(&h), "Bearer access");
                    let (aud, lxm) = (q["aud"].clone(), q["lxm"].clone());
                    s.lock().unwrap().minted.push((aud, lxm.clone()));
                    Json(json!({"token": format!("token-for-{lxm}")}))
                },
            ),
        )
        .route(
            "/xrpc/tools.ozone.moderation.queryStatuses",
            get(|State(s): State<Shared>, h: AxumHeaders| async move {
                s.lock()
                    .unwrap()
                    .calls
                    .push((QUERY_STATUSES.into(), auth(&h), Value::Null));
                Json(json!({"subjectStatuses": [
                    {"takendown": true, "suspendUntil": "2026-11-09T00:00:00Z"}
                ]}))
            }),
        )
        .route(
            "/xrpc/tools.ozone.moderation.queryEvents",
            get(|State(s): State<Shared>, h: AxumHeaders| async move {
                s.lock()
                    .unwrap()
                    .calls
                    .push((QUERY_EVENTS.into(), auth(&h), Value::Null));
                Json(json!({"events": [
                    {"id": 7, "event": {"$type": "x", "durationInHours": 24},
                     "createdAt": "2026-11-08T00:00:00.000Z",
                     "modTool": {"name": "cairn-ui",
                                 "meta": {"suspensionStart": "2026-11-01T00:00:00.000Z"}}}
                ]}))
            }),
        )
        .route(
            "/xrpc/tools.ozone.moderation.getRepo",
            get(|State(s): State<Shared>, h: AxumHeaders| async move {
                s.lock()
                    .unwrap()
                    .calls
                    .push((GET_REPO.into(), auth(&h), Value::Null));
                Json(json!({"did": ACCT, "labels": [
                    {"val": "spam", "exp": "2026-11-10T00:00:00Z"},
                    {"val": "rude", "neg": true}
                ]}))
            }),
        )
        .route(
            "/xrpc/tools.ozone.moderation.emitEvent",
            post(
                |State(s): State<Shared>, h: AxumHeaders, Json(b): Json<Value>| async move {
                    s.lock()
                        .unwrap()
                        .calls
                        .push((EMIT_EVENT.into(), auth(&h), b));
                    Json(json!({"id": 1}))
                },
            ),
        )
        .with_state(seen);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Url::parse(&format!("http://{addr}")).unwrap()
}

/// Every read and every action goes to cairn's admin XRPC with a token the
/// moderator's PDS minted for that very method and for cairn's DID; the
/// current state is read from `queryStatuses` and the view's labels.
#[tokio::test]
async fn the_replay_acts_as_the_moderator_over_admin_xrpc() {
    let seen = Shared::default();
    let base = stub(seen.clone()).await;
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let moderator = Moderator::login(&http, &base, MOD_DID, "app-password")
        .await
        .unwrap();
    let api = CairnApi {
        base: base.clone(),
        aud: CAIRN_DID.into(),
        moderator,
    };
    let current = api.current(ACCT).await.unwrap();
    let until = time("t", "", "2026-11-09T00:00:00Z").unwrap();
    assert_eq!(current.takedown, Some(End::Until(until)));
    assert_eq!(
        current.suspension_start,
        Some(time("t", "", "2026-11-01T00:00:00Z").unwrap()),
        "the marker of the latest timed account takedown wins over its own time"
    );
    assert_eq!(
        current.labels,
        BTreeMap::from([(
            "spam".to_owned(),
            Some(time("t", "", "2026-11-10T00:00:00Z").unwrap())
        )]),
        "negated labels are not current"
    );

    let p = plan(
        &[facts(record(ACCT), current, false, false)],
        until - TimeDelta::hours(1),
    )
    .unwrap();
    assert_eq!(actions(&p), vec![(Stage::Reversals, ACCT, Action::Reverse)]);
    execute(&api, &p, &BTreeMap::new()).await.unwrap();

    let seen = seen.lock().unwrap();
    for (aud, _) in &seen.minted {
        assert_eq!(aud, CAIRN_DID);
    }
    for (nsid, authorization, _) in &seen.calls {
        assert_eq!(authorization, &format!("Bearer token-for-{nsid}"), "{nsid}");
    }
    let emits: Vec<&Value> = seen
        .calls
        .iter()
        .filter(|(n, ..)| n == EMIT_EVENT)
        .map(|(.., b)| b)
        .collect();
    assert_eq!(emits.len(), 1);
    assert_eq!(
        emits[0]["event"]["$type"],
        json!(format!("{DEFS}#modEventReverseTakedown"))
    );
    assert_eq!(emits[0]["createdBy"], json!(MOD_DID));
}

/// In a `stubs` build the replay resolves DIDs where `cairn serve` does:
/// `[dev] plc_url`, over a client that admits `[dev] stub_origins` (a
/// plain client refused the stub PLC's `http` URL, so no subject's
/// DID resolved and the replay stopped at its first subject).
#[cfg(feature = "stubs")]
#[tokio::test]
async fn the_replay_resolves_dids_at_the_configured_stub_plc() {
    async fn plc(axum::extract::Path(did): axum::extract::Path<String>) -> Json<Value> {
        let pds = json!({"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
                         "serviceEndpoint": "https://pds.example"});
        Json(json!({"id": did, "alsoKnownAs": [], "service": [pds]}))
    }
    let app = axum::Router::new().route("/{did}", get(plc));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let text = format!(
        r#"
[service]
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "/k"
[kryphocron_labeler]
did = "did:web:labels-kryphocron.mod.example"
public_url = "https://labels-kryphocron.mod.example"
signing_key_path = "/pk"
[prism]
did = "did:web:prism.example"
[ui]
oauth_key_path = "/o"
[dev]
stub_origins = ["http://{addr}"]
plc_url = "http://{addr}"
"#
    );
    let env = |n: &str| (n == "CAIRN_DATABASE_URL").then(|| "postgres://u@h/d".to_owned());
    let loaded = crate::config::load(&text, &env).unwrap();
    let (_, resolver) = replay_clients(&loaded);
    let doc = resolver
        .resolve(ACCT, Freshness::Fresh)
        .await
        .expect("the stub PLC answers");
    assert_eq!(doc.pds_endpoint().unwrap().as_str(), "https://pds.example/");
}
