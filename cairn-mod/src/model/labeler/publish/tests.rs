//! Records, read-back, drift and the plan.

use std::sync::Arc;

use serde_json::json;

use super::*;
use crate::auth::key::SigningKey;
use crate::clients::http::FetchPolicy;
use crate::model::record::check_version;
use crate::stubs::{Ctl, plc, spawn};
use crate::testing::config_with;
use crate::testing::labelers::{NewIdentity, import_primary, insert_labeler};

fn stub_http() -> HttpClient {
    HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    })
}

fn resolver(plc_base: &str) -> DidResolver {
    DidResolver::with(
        stub_http(),
        Url::parse(plc_base).unwrap(),
        Arc::new(crate::clock::SystemClock),
    )
}

#[test]
fn drift_ignores_created_at_and_the_order_of_definitions_and_reasons() {
    let a = json!({
        "$type": SERVICE_COLLECTION,
        "policies": {"labelValues": ["a", "b"], "labelValueDefinitions": [
            {"identifier": "a", "severity": "alert"}, {"identifier": "b", "severity": "inform"}]},
        "reasonTypes": ["x", "y"],
        "subjectCollections": ["c1"],
        "createdAt": "2026-01-01T00:00:00Z",
    });
    let mut b = a.clone();
    b["createdAt"] = json!("2026-11-11T00:00:00Z");
    b["policies"]["labelValueDefinitions"] = json!([
        {"identifier": "b", "severity": "inform"}, {"identifier": "a", "severity": "alert"}]);
    b["reasonTypes"] = json!(["y", "x", "y"]);
    assert!(diff(&a, &b).is_empty(), "{:?}", diff(&a, &b));
    // A changed definition and a changed collection list are fields.
    b["policies"]["labelValueDefinitions"][0]["severity"] = json!("alert");
    b["subjectCollections"] = json!(["c1", "c2"]);
    let d = diff(&a, &b);
    let fields: Vec<&str> = d.iter().map(|f| f.field.as_str()).collect();
    assert_eq!(
        fields,
        ["policies.labelValueDefinitions.b", "subjectCollections"]
    );
    assert_eq!(d[1].local.as_deref(), Some(r#"["c1"]"#));
    // A field on one side only.
    let mut c = a.clone();
    c.as_object_mut().unwrap().remove("reasonTypes");
    let d = diff(&a, &c);
    assert_eq!(d[0].field, "reasonTypes");
    assert_eq!(d[0].published, None);
    // The three states besides in sync.
    assert_eq!(status_of(Some(&a), None), RecordStatus::NotRead);
    assert_eq!(
        status_of(Some(&a), Some(&ReadBack::Missing)),
        RecordStatus::Missing
    );
    assert_eq!(
        status_of(Some(&a), Some(&ReadBack::Failed("x".into()))),
        RecordStatus::Unreadable
    );
    assert_eq!(status_of(None, None), RecordStatus::NotComputed);
    assert_eq!(
        status_of(
            Some(&a),
            Some(&ReadBack::Found {
                cid: "c".into(),
                value: b.clone()
            })
        )
        .word(),
        "drift"
    );
    for (s, drifts) in [
        (RecordStatus::Missing, true),
        // A failed read (usually no #atproto_pds yet) is shown on the
        // labeler's page, not as a header banner.
        (RecordStatus::Unreadable, false),
        (RecordStatus::Drift(vec![]), true),
        (RecordStatus::InSync, false),
        (RecordStatus::NotRead, false),
        (RecordStatus::NotComputed, false),
    ] {
        assert_eq!(s.drifts(), drifts, "{s:?}");
    }
}

/// The PDS stub serving `records` (`(did, collection, value)`), with
/// their own CIDs.
async fn pds_with(records: &[(&str, &str, Value)]) -> (Ctl, String) {
    let pds = Ctl::new(crate::stubs::pds::initial());
    for (did, coll, value) in records {
        let cid = check_version(value, None).unwrap().cid.canonical();
        pds.update(|s| {
            s["records"][format!("at://{did}/{coll}/self")] = json!({"cid": cid, "value": value});
        });
    }
    let (addr, _) = spawn(
        crate::stubs::pds::router(pds.clone()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    (pds, format!("http://{addr}"))
}

async fn set_pds(pool: &PgPool, did: &str, url: &str) {
    sqlx::query("UPDATE labeler_identity SET pds_url = $1 WHERE did = $2")
        .bind(url)
        .bind(did)
        .execute(pool)
        .await
        .unwrap();
}

/// After the migration, a read-back of what the old command
/// published from the same lists shows no drift; a definition edited later
/// does, in that labeler's records only.
#[crate::testing::cairn_test]
async fn after_the_migration_a_read_back_shows_no_drift(pool: PgPool) {
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let registry = import_primary(&pool, &loaded.config).await;
    // What `publish-service-record` wrote before the migration, from the
    // TOML lists (the defaults), for community.
    let (reasons, labels) = crate::cli::publish_service_record::load_lists(&loaded).unwrap();
    let t = "2026-10-01T00:00:00.000Z";
    let (public, kryphocron) = (
        "did:web:mod.example",
        "did:web:labels-kryphocron.mod.example",
    );
    let (_pds, url) = pds_with(&[
        (
            public,
            SERVICE_COLLECTION,
            crate::cli::publish_service_record::service_record(&reasons, &labels, t),
        ),
        (public, REASON_SET_COLLECTION, reasons.reason_set_record(t)),
        (
            kryphocron,
            SERVICE_COLLECTION,
            kryphocron_service_record(&labels, t),
        ),
    ])
    .await;
    set_pds(&pool, public, &url).await;
    set_pds(&pool, kryphocron, &url).await;
    registry.reload(1).await.unwrap();
    let r = resolver("http://127.0.0.1:9");
    let l = registry.primary().unwrap().labeler.get();
    for i in &l.identities {
        let reads = read_back(&pool, &stub_http(), &r, &l, i).await.unwrap();
        assert!(
            reads
                .iter()
                .all(|(_, rb)| matches!(rb, ReadBack::Found { .. })),
            "{reads:?}"
        );
    }
    let drift = super::drift(&pool, &registry).await.unwrap();
    assert!(drift.is_empty(), "{drift:?}");
    let plans = plan(&pool, &r, &registry, 1, Some(Mode::Community))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(plans.len(), 2);
    for p in &plans {
        assert!(p.records.iter().all(|r| r.status == RecordStatus::InSync));
        assert_eq!(p.doc.how, DocHow::CairnServes);
        assert!(p.blocked().unwrap().contains("nothing to publish"));
    }
    // A stored row per record, with its CID.
    let rows = rows(&pool, &[l.identities[0].id]).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.read_at.is_some()));
    // The records do not depend on the mode, so whatever
    // mode the plan is read in, nothing drifts.
    for mode in [None, Some(Mode::KryphocronOnly), Some(Mode::Full)] {
        let plans = plan(&pool, &r, &registry, 1, mode).await.unwrap().unwrap();
        assert!(
            plans
                .iter()
                .all(|p| p.records.iter().all(|r| r.status == RecordStatus::InSync)),
            "{mode:?}"
        );
    }
    // A definition removed later: both identities' records drift (the twin
    // shares its parent's definitions).
    sqlx::query("UPDATE label_definition SET state = 'removed' WHERE labeler_id = 1 AND position = (SELECT min(position) FROM label_definition WHERE labeler_id = 1)")
        .execute(&pool)
        .await
        .unwrap();
    registry.reload(1).await.unwrap();
    let drift = super::drift(&pool, &registry).await.unwrap();
    let dids: Vec<&str> = drift.iter().map(|d| d.did.as_str()).collect();
    assert_eq!(dids, [public, kryphocron], "{drift:?}");
    let plans = plan(&pool, &r, &registry, 1, Some(Mode::Community))
        .await
        .unwrap()
        .unwrap();
    let RecordStatus::Drift(d) = &plans[0].records[0].status else {
        panic!("drift");
    };
    assert!(
        d.iter()
            .any(|f| f.field.starts_with("policies.labelValueDefinitions.")),
        "{d:?}"
    );
    assert!(plans[0].blocked().is_none());
    assert_eq!(
        plans[0].scopes(),
        ["atproto", "repo:app.bsky.labeler.service"]
    );
}

/// A missing record and a failed read are their own states; an identity
/// whose document is not cairn's is read at its resolved `#atproto_pds`.
#[crate::testing::cairn_test]
async fn a_missing_record_and_a_failed_read_are_stored(pool: PgPool) {
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let registry = import_primary(&pool, &loaded.config).await;
    let (pds, url) = pds_with(&[]).await;
    let plc_ctl = Ctl::new(plc::initial());
    let (paddr, _) = spawn(plc::router(plc_ctl.clone()), "127.0.0.1:0".parse().unwrap()).await;
    let did = "did:plc:eumoderationzaaaaaaaaaaa";
    plc_ctl.update(|s| s["docs"][did] = plc::doc(did, &url, None));
    let key = SigningKey::from_bytes([9; 32]);
    let id = insert_labeler(
        &pool,
        "eu",
        Kind::Moderation,
        NewIdentity {
            did,
            origin: "https://eu.example",
            key: Some(&key),
        },
        None,
    )
    .await;
    registry.reload(id).await.unwrap();
    let r = resolver(&format!("http://{paddr}"));
    let entry = registry.entry(id).unwrap();
    let l = entry.labeler.get();
    let reads = read_back(&pool, &stub_http(), &r, &l, &l.identities[0])
        .await
        .unwrap();
    assert_eq!(reads.len(), 2, "a moderation labeler's two records");
    assert!(reads.iter().all(|(_, rb)| *rb == ReadBack::Missing));
    let p = identity_plan(
        &pool,
        &r,
        &entry,
        &l.identities[0],
        Some(Mode::Community),
        Freshness::Fresh,
    )
    .await
    .unwrap();
    assert!(p.records.iter().all(|r| r.status == RecordStatus::Missing));
    // No twin: no postPrivate in its record.
    let service = p.records[0].local.as_ref().unwrap();
    assert!(
        !service["subjectCollections"]
            .to_string()
            .contains("postPrivate")
    );
    assert!(service.get("createdAt").is_none());
    // Its document names no labeler endpoint or label key yet: a PLC
    // operation is planned.
    assert_eq!(p.doc.how, DocHow::PlcOperation);
    assert_eq!(
        p.doc.change.labeler_endpoint,
        Some((None, "https://eu.example".into()))
    );
    assert_eq!(
        p.doc.change.label_key,
        Some((None, key.did_key())),
        "the active key"
    );
    assert!(p.plc_planned());
    assert_eq!(
        p.scopes(),
        [
            "atproto",
            "repo:app.bsky.labeler.service",
            "repo:tools.cairn.report.reasonSet",
            "identity:*"
        ]
    );
    let h = p.hash();
    assert_eq!(h.len(), 64);
    assert_eq!(h, p.clone().hash(), "stable");
    // The PDS failing its reads: `failed`, and the plan blocks.
    let uri = format!("at://{did}/{SERVICE_COLLECTION}/self");
    pds.update(|s| s["read"]["fail"] = json!({uri: 502}));
    let reads = read_back(&pool, &stub_http(), &r, &l, &l.identities[0])
        .await
        .unwrap();
    assert!(matches!(reads[0].1, ReadBack::Failed(_)));
    let p = identity_plan(
        &pool,
        &r,
        &entry,
        &l.identities[0],
        Some(Mode::Community),
        Freshness::Fresh,
    )
    .await
    .unwrap();
    assert_eq!(p.records[0].status, RecordStatus::Unreadable);
    assert!(p.blocked().unwrap().contains("Check again"));
    // Unscoped: the records are computed all the same.
    let p = identity_plan(&pool, &r, &entry, &l.identities[0], None, Freshness::Fresh)
        .await
        .unwrap();
    assert!(p.records.iter().all(|r| r.local.is_some()));
    assert_eq!(p.records[0].status, RecordStatus::Unreadable);
}

/// The "community only" setting's "also hide reporting from other apps":
/// the public service record keeps its normal report lists until it is
/// set, then carries the three lists present and empty; the reason set is
/// unchanged.
#[test]
fn hiding_reporting_publishes_empty_report_lists() {
    use crate::model::labeler::reporting::Reporting;
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let (reasons, labels) = crate::cli::publish_service_record::load_lists(&loaded).unwrap();
    let identity = Identity {
        id: 2,
        uuid: "00000000-0000-0000-0000-000000000002".into(),
        side: Side::Public,
        did: "did:plc:mod2zaaaaaaaaaaaaaaaaaaa".into(),
        origin: "https://mod2.example".into(),
        host: "mod2.example".into(),
        doc_mode: DocMode::Plc,
        pds_url: None,
        repo_key: None,
        active_key: None,
        handle: None,
        did_document_base: None,
    };
    let mut l = Labeler {
        id: 2,
        slug: "mod2".into(),
        display_name: "mod2".into(),
        kind: Kind::Moderation,
        state: "active".into(),
        is_primary: false,
        hidden: false,
        identities: vec![identity.clone()],
        reporting: Reporting::default(),
        umbrae_id: None,
        umbrae_twin_of: None,
    };
    let service = |l: &Labeler| {
        local_record(l, &identity, RecordKind::Service, (&labels, &reasons), "t").unwrap()
    };
    let normal = service(&l);
    assert!(!normal["reasonTypes"].as_array().unwrap().is_empty());
    assert_eq!(normal["subjectTypes"], json!(["account", "record"]));
    // No twin: the public collections apps report.
    assert!(!normal["subjectCollections"].as_array().unwrap().is_empty());

    // Community only alone keeps the lists.
    l.reporting.community_only = true;
    assert_eq!(service(&l), normal);

    l.reporting.hide_other_apps = true;
    let hidden = service(&l);
    for k in ["reasonTypes", "subjectTypes", "subjectCollections"] {
        assert_eq!(hidden[k], json!([]), "{k}");
    }
    assert_eq!(hidden["policies"], normal["policies"], "labels unchanged");
    let set = |l: &Labeler| {
        local_record(
            l,
            &identity,
            RecordKind::ReasonSet,
            (&labels, &reasons),
            "t",
        )
    };
    assert_eq!(
        set(&l),
        set(&Labeler {
            reporting: Reporting::default(),
            ..l.clone()
        })
    );
}

/// The plan's hash covers what is written: the same lists hash the same,
/// an edited definition does not.
#[test]
fn the_hash_follows_what_would_be_written() {
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let (reasons, labels) = crate::cli::publish_service_record::load_lists(&loaded).unwrap();
    let identity = Identity {
        id: 2,
        uuid: "00000000-0000-0000-0000-000000000002".into(),
        side: Side::Public,
        did: "did:plc:euzaaaaaaaaaaaaaaaaaaaaa".into(),
        origin: "https://eu.example".into(),
        host: "eu.example".into(),
        doc_mode: DocMode::Plc,
        pds_url: None,
        repo_key: None,
        active_key: None,
        handle: None,
        did_document_base: None,
    };
    let l = Labeler {
        id: 2,
        slug: "eu".into(),
        display_name: "eu".into(),
        kind: Kind::LabelsOnly,
        state: "active".into(),
        is_primary: false,
        hidden: false,
        identities: vec![identity.clone()],
        reporting: Default::default(),
        umbrae_id: None,
        umbrae_twin_of: None,
    };
    let mk = |labels: &LabelValues| {
        let local = local_record(&l, &identity, RecordKind::Service, (labels, &reasons), "");
        IdentityPlan {
            identity: identity.clone(),
            records: vec![RecordPlan {
                kind: RecordKind::Service,
                local: local.clone(),
                read: Some(ReadBack::Missing),
                status: RecordStatus::Missing,
            }],
            doc: DocPlan {
                how: DocHow::PlcOperation,
                change: DocChange {
                    labeler_endpoint: None,
                    label_key: None,
                },
                unreadable: None,
            },
            mode: None,
            profile_original: None,
            account: Account::Present,
        }
    };
    let a = mk(&labels);
    assert_eq!(a.hash(), mk(&labels).hash());
    let mut edited = labels.clone();
    edited.values[0].adult_only = !edited.values[0].adult_only;
    assert_ne!(a.hash(), mk(&edited).hash());
    // A labels-only record is computed without a mode.
    assert!(a.records[0].local.is_some());
    assert!(a.blocked().is_none());
    assert_eq!(a.scopes(), ["atproto", "repo:app.bsky.labeler.service"]);
}
