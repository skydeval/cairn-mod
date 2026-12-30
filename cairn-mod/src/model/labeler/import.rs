//! The first start after the multi-labeler migration:
//! import labeler 1 from the TOML configuration, then backfill the shared
//! tables, all before the listener binds.
//!
//! 1. **Indexes.** `cairn serve` first checks every new index is valid
//!    and ready ([`crate::db::indexes::not_ready`]), exit 78 otherwise.
//! 2. **Import** ([`import`]), once: one transaction, under the instance
//!    lock and the chain-tip lock, writes the primary's two identities from
//!    `[service]` and `[kryphocron_labeler]` (`did`, `public_url`, `pds_url`,
//!    `repo_key`; the DIDs were already compared with, or on a fresh
//!    install recorded in, `service_state.labeler_dids`), their keys (the
//!    TOML key files, as `n = 0` rows marked `toml`), the definitions and
//!    reasons exactly as `load()` resolves them (the file, or the
//!    default set), the last publish from `service_state.published_mode`
//!    into `labeler_publish`, and one `config_change` row, `imported`.
//! 3. **Every start** compares the database's primary pair with the TOML
//!    (`did` and `public_url`; exit 78 on a difference), and, once the
//!    import is done, logs `labeler_config_superseded` for a
//!    `reasons_file` or `definitions_file` still set.
//! 4. **Backfill** ([`backfill`]), in batches of 10 000 rows, each its own
//!    transaction, idempotent: `holders = {1}` on applied outbox account and
//!    record rows, `parents` from `parent_uris` with labeler 1, and
//!    `prism_reindex_check.ask_as` from the routing function. It ends by
//!    setting `service_state.labelers_backfilled`; a start that finds it unset
//!    resumes, one that finds it set does nothing.
//!
//! **Nothing published changes.** The DIDs, keys, origins and label rows are
//! the ones the TOML names; no label row is touched, so every identity's
//! sequence and every subscriber's cursor continue, and the documents built
//! from the imported rows are the ones served before it.
//!
//! **Sidecars and the import without a key**.
//! The import reuses the uuid of a `key_dir` sidecar naming the DID it
//! imports, so a database restored from before the migration, re-imported,
//! still matches its rotated key files. When an identity's TOML key file
//! (or its `signing_key_path` setting) is missing and that sidecar's uuid
//! has a key file in `key_dir`, the identity is written with no key row
//! ([`plan_keys`]): the files are named by no row, the "newer key exists"
//! rule holds, and serve starts with it unable to sign until `cairn admin
//! key adopt` gives it an active key.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};

use super::{BACKFILLED_KEY, PRIMARY, SUPERSEDED_EVENT, notify, store};
use crate::auth::key::SigningKey;
use crate::config::{Config, NormalizedUrl};
use crate::db::audit::{NewConfigChange, append_config_change};
use crate::db::{OrderedTx, TxError};
use crate::model::label_values::LabelValues;
use crate::model::labels::identity::{LabelerKind, kind_for_uri};
use crate::model::reasons::ReasonList;
use crate::model::scope::PUBLISHED_KEY;
use crate::xrpc::discovery::did_web_of;

use super::registry::{DocMode, Side};

/// The backfill's batch size, in rows.
pub const BACKFILL_BATCH: i64 = 10_000;

/// Whether the first start has imported labeler 1 (its identities exist).
///
/// # Errors
///
/// A database error.
pub async fn imported(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM labeler_identity WHERE labeler_id = $1)")
        .bind(PRIMARY)
        .fetch_one(conn)
        .await
}

/// One identity of the primary pair, as the TOML names it.
#[derive(Debug, Clone, Copy)]
pub struct TomlIdentity<'a> {
    /// `did`.
    pub did: &'a str,
    /// `public_url`.
    pub origin: &'a NormalizedUrl,
    /// `pds_url`.
    pub pds_url: Option<&'a NormalizedUrl>,
    /// `repo_key`.
    pub repo_key: Option<&'a str>,
    /// The loaded `signing_key_path` key; `None` writes no key row (above).
    pub key: Option<&'a SigningKey>,
    /// A uuid to reuse (a sidecar's); `None` draws a new one.
    pub uuid: Option<&'a str>,
    /// The account's handle (`labeler_identity.handle`); `None` from the
    /// TOML.
    pub handle: Option<&'a str>,
    /// The DID document served as it is, with cairn's own entries
    /// reconciled (`labeler_identity.did_document_base`); `None` from the
    /// TOML.
    pub did_document_base: Option<&'a serde_json::Value>,
    /// Older keys of this identity cairn never held the private half of,
    /// each a `did:key`: rows `n = 1, 2, …` in this order, state `deleted`.
    /// Empty from the TOML.
    pub older_keys: &'a [String],
}

/// Where the public identity's last publish comes from.
#[derive(Debug, Clone)]
pub enum Publish<'a> {
    /// `service_state.published_mode`, written by `publish-service-record`
    /// (the first start's import).
    FromServiceState,
    /// The published service record as read back from the labeler's repo.
    ReadBack {
        /// Its CID.
        cid: Option<&'a str>,
        /// Its value.
        value: Option<&'a serde_json::Value>,
        /// When it was read.
        read_at: DateTime<Utc>,
        /// `ok`, `missing` or `failed`.
        read_state: &'static str,
    },
}

/// What the import reads from the configuration.
#[derive(Debug, Clone)]
pub struct Sources<'a> {
    /// `[service]`.
    pub public: TomlIdentity<'a>,
    /// `[kryphocron_labeler]`.
    pub kryphocron: TomlIdentity<'a>,
    /// The definitions as `load()` resolved them.
    pub definitions: &'a LabelValues,
    /// Where they came from (`file` or `default`).
    pub definitions_from: &'static str,
    /// The reasons as `load()` resolved them.
    pub reasons: &'a ReasonList,
    /// Where they came from.
    pub reasons_from: &'static str,
    /// The public identity's last publish.
    pub publish: Publish<'a>,
}

impl<'a> Sources<'a> {
    /// The primary pair from `config`, with the loaded keys (`None`: the
    /// sidecar fallback, no key row) and lists.
    pub fn from_config(
        config: &'a Config,
        keys: (Option<&'a SigningKey>, Option<&'a SigningKey>),
        definitions: &'a LabelValues,
        reasons: &'a ReasonList,
    ) -> Self {
        Self {
            public: TomlIdentity {
                did: config.service.did.as_str(),
                origin: &config.service.public_url,
                pds_url: config.service.pds_url.as_ref(),
                repo_key: config.service.repo_key.as_deref(),
                key: keys.0,
                uuid: None,
                handle: None,
                did_document_base: None,
                older_keys: &[],
            },
            kryphocron: TomlIdentity {
                did: config.kryphocron_labeler.did.as_str(),
                origin: &config.kryphocron_labeler.public_url,
                pds_url: config.kryphocron_labeler.pds_url.as_ref(),
                repo_key: config.kryphocron_labeler.repo_key.as_deref(),
                key: keys.1,
                uuid: None,
                handle: None,
                did_document_base: None,
                older_keys: &[],
            },
            publish: Publish::FromServiceState,
            definitions,
            definitions_from: if config.labels.definitions_file.is_some() {
                "file"
            } else {
                "default"
            },
            reasons,
            reasons_from: if config.reports.reasons_file.is_some() {
                "file"
            } else {
                "default"
            },
        }
    }
}

/// One identity's key for the import, from its TOML key and
/// the key directory's sidecars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPlan {
    /// The uuid of a sidecar naming the DID, reused.
    pub uuid: Option<String>,
    /// Whether the TOML key is written as its `n = 0` row (`false`: the
    /// sidecar fallback, no key row).
    pub write_key: bool,
}

/// Plan identity `did`'s import: reuse the uuid of a sidecar naming it;
/// write its TOML key when it loaded (`toml_loaded`); otherwise fall back to
/// no key row when that sidecar's uuid has a key file in `key_dir`
/// (`files`). `None`: the TOML key did not load and there is no fallback
/// (the start exits 78).
pub fn plan_keys(
    did: &str,
    toml_loaded: bool,
    sidecars: &[super::keys::Sidecar],
    files: &[super::keys::KeyFileName],
) -> Option<KeyPlan> {
    let uuid = sidecars
        .iter()
        .find(|s| s.did == did)
        .map(|s| s.uuid.clone());
    if toml_loaded {
        return Some(KeyPlan {
            uuid,
            write_key: true,
        });
    }
    let has_file = uuid
        .as_ref()
        .is_some_and(|u| files.iter().any(|f| &f.uuid == u));
    has_file.then_some(KeyPlan {
        uuid,
        write_key: false,
    })
}

/// How an identity's document is published, from its DID and origin: a
/// `did:web` of its own origin's host is one cairn serves.
pub fn doc_mode_of(did: &str, origin: &NormalizedUrl) -> DocMode {
    if did == did_web_of(origin) {
        DocMode::CairnWeb
    } else if did.starts_with("did:web:") {
        DocMode::ExternalWeb
    } else {
        DocMode::Plc
    }
}

/// What [`import`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Imported {
    /// Labeler 1 was filled now.
    Now {
        /// Definitions written.
        definitions: usize,
        /// Reasons written.
        reasons: usize,
    },
    /// An earlier start had filled it; nothing was written.
    Earlier,
}

async fn insert_identity(
    conn: &mut PgConnection,
    side: Side,
    t: &TomlIdentity<'_>,
    now: DateTime<Utc>,
) -> Result<i64, sqlx::Error> {
    let (id, uuid): (i64, String) = sqlx::query_as(
        "INSERT INTO labeler_identity
             (uuid, labeler_id, side, did, origin, host, doc_mode, pds_url, repo_key,
              activated_at, created_at, handle, did_document_base)
         VALUES (coalesce($1::uuid, gen_random_uuid()), $2, $3, $4, $5, $6, $7, $8, $9, $10, $10,
                 $11, $12)
         RETURNING id, uuid::text",
    )
    .bind(t.uuid)
    .bind(PRIMARY)
    .bind(side.as_str())
    .bind(t.did)
    .bind(t.origin.as_str())
    .bind(t.origin.authority())
    .bind(doc_mode_of(t.did, t.origin).as_str())
    .bind(t.pds_url.map(NormalizedUrl::as_str))
    .bind(t.repo_key)
    .bind(now)
    .bind(t.handle)
    .bind(t.did_document_base)
    .fetch_one(&mut *conn)
    .await?;
    for (n, key) in (1_i32..).zip(t.older_keys) {
        sqlx::query(
            "INSERT INTO labeler_key (identity_id, n, file, public_key, state, created_at)
             VALUES ($1, $2, $3, $4, 'deleted', $5)",
        )
        .bind(id)
        .bind(n)
        .bind(format!("{uuid}-{n}.key"))
        .bind(key)
        .bind(now)
        .execute(&mut *conn)
        .await?;
    }
    if let Some(key) = t.key {
        sqlx::query(
            "INSERT INTO labeler_key (identity_id, n, file, public_key, state, created_at,
                                      activated_at)
             VALUES ($1, 0, 'toml', $2, 'active', $3, $3)",
        )
        .bind(id)
        .bind(key.did_key())
        .bind(now)
        .execute(&mut *conn)
        .await?;
    }
    Ok(id)
}

/// The last publish (`service_state.published_mode`, written by
/// `publish-service-record`) as the public identity's `labeler_publish`
/// rows. Returns whether there was one.
async fn import_publish(conn: &mut PgConnection, public_id: i64) -> Result<bool, sqlx::Error> {
    let n = sqlx::query(
        "INSERT INTO labeler_publish
             (identity_id, record_kind, published_cid, published_at, published_by,
              published_via, mode)
         SELECT $1, k.kind, s.value ->> k.field, (s.value ->> 'at')::timestamptz, 'operator',
                'cli', CASE WHEN k.kind = 'service' THEN s.value ->> 'mode' END
         FROM service_state s,
              (VALUES ('service', 'service_cid'), ('reason_set', 'reason_set_cid')) AS k (kind, field)
         WHERE s.key = $2 AND jsonb_typeof(s.value -> k.field) = 'string'",
    )
    .bind(public_id)
    .bind(PUBLISHED_KEY)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// The import's publish: the read-back of the published service record as
/// the public identity's `service` row. Returns whether a record was read.
async fn insert_read_back(
    conn: &mut PgConnection,
    public_id: i64,
    cid: Option<&str>,
    value: Option<&serde_json::Value>,
    read_at: DateTime<Utc>,
    read_state: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "INSERT INTO labeler_publish (identity_id, record_kind, read_cid, read_value, read_at,
                                      read_state)
         VALUES ($1, 'service', $2, $3, $4, $5)",
    )
    .bind(public_id)
    .bind(cid)
    .bind(value)
    .bind(read_at)
    .bind(read_state)
    .execute(conn)
    .await?;
    Ok(read_state == "ok")
}

/// What [`import_in`] wrote.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportedIn {
    /// Definitions written.
    pub definitions: usize,
    /// Reasons written.
    pub reasons: usize,
    /// The `imported` audit row's body, `members` null: the caller appends
    /// it (with its members, if it imports them).
    pub body: serde_json::Value,
}

/// Write labeler 1's identities, keys, definitions, reasons and publish
/// from `sources` at `now`, in the caller's transaction (after the chain-tip
/// lock), and notify the registry. It neither imports the members nor
/// appends the `imported` row: it returns that row's body.
///
/// # Errors
///
/// A database error.
pub async fn import_in(
    conn: &mut PgConnection,
    sources: &Sources<'_>,
    now: DateTime<Utc>,
) -> Result<ImportedIn, sqlx::Error> {
    let public_id = insert_identity(conn, Side::Public, &sources.public, now).await?;
    insert_identity(conn, Side::Kryphocron, &sources.kryphocron, now).await?;
    let definitions =
        store::insert_definitions(conn, PRIMARY, sources.definitions, "operator", now).await?;
    let reasons = store::insert_reasons(conn, PRIMARY, sources.reasons, "operator", now).await?;
    let published = match &sources.publish {
        Publish::FromServiceState => import_publish(conn, public_id).await?,
        Publish::ReadBack {
            cid,
            value,
            read_at,
            read_state,
        } => insert_read_back(conn, public_id, *cid, *value, *read_at, read_state).await?,
    };
    notify(conn, PRIMARY).await?;
    Ok(ImportedIn {
        definitions,
        reasons,
        body: serde_json::json!({
            "public": sources.public.did,
            "kryphocron": sources.kryphocron.did,
            "keys": usize::from(sources.public.key.is_some())
                + usize::from(sources.kryphocron.key.is_some()),
            "definitions": definitions,
            "definitionsFrom": sources.definitions_from,
            "reasons": reasons,
            "reasonsFrom": sources.reasons_from,
            "published": published,
            "members": null,
        }),
    })
}

/// Fill labeler 1 from `sources`, once (step 2). A later call finds it
/// filled and writes nothing.
///
/// # Errors
///
/// A database error; nothing is written then.
pub async fn import(pool: &PgPool, sources: &Sources<'_>) -> Result<Imported, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    // The chain-tip lock first: the `config_change` row joins the chain, and
    // the lock serializes this with every other chain writer.
    tx.lock_chain_tip().await?;
    let now = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    if imported(conn).await? {
        tx.rollback().await?;
        return Ok(Imported::Earlier);
    }
    let done = import_in(conn, sources, now).await?;
    let members = import_members_in(conn).await?;
    let mut body = done.body;
    body["members"] = members.map_or(serde_json::Value::Null, |m| m.body());
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(PRIMARY),
            actor: "operator".into(),
            kind: "imported".into(),
            body,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Imported::Now {
        definitions: done.definitions,
        reasons: done.reasons,
    })
}

/// The `service_state` key set once the `member.role` roles are imported.
pub const MEMBERS_IMPORTED_KEY: &str = "members_imported";

/// The log event when no owner has an effective assignment on the primary
/// after the member import.
pub const NO_OWNER_EVENT: &str = "no_owner_after_import";

/// What the member import did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MembersImported {
    /// Members given their `member.role` as the primary's role.
    pub roles: u64,
    /// Enabled admins given the built-in `admin` as instance role.
    pub instance_admins: u64,
    /// Disabled members whose flag moved to the primary.
    pub disabled_moved: u64,
}

impl MembersImported {
    fn body(self) -> serde_json::Value {
        serde_json::json!({
            "roles": self.roles,
            "instanceAdmins": self.instance_admins,
            "disabledMoved": self.disabled_moved,
        })
    }
}

/// Import the `member.role` roles, once, in the caller's
/// transaction: every `member` row whose `member.role` is set gets that
/// built-in role on the primary; every enabled admin gets the built-in
/// `admin` as instance role where it is still null; every disabled member
/// keeps its primary role with the primary's `disabled` flag set, has the
/// roster-wide flag cleared and gets no instance role. `None` when an
/// earlier run did it (the marker is set).
///
/// # Errors
///
/// A database error.
pub async fn import_members_in(
    conn: &mut PgConnection,
) -> Result<Option<MembersImported>, sqlx::Error> {
    let done: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
            .bind(MEMBERS_IMPORTED_KEY)
            .fetch_optional(&mut *conn)
            .await?;
    if done == Some(serde_json::Value::Bool(true)) {
        return Ok(None);
    }
    // A row the new binary already wrote (a role given since) is kept; only
    // the flag moves below.
    let roles = sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by,
                                  granted_at, created_at)
         SELECT m.did, $1, r.id, false, 'operator', clock_timestamp(), clock_timestamp()
         FROM member m JOIN role r ON r.built_in = m.role
         WHERE m.role IS NOT NULL
         ON CONFLICT (member_did, labeler_id) DO NOTHING",
    )
    .bind(PRIMARY)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let instance_admins = sqlx::query(
        "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE built_in = 'admin')
         WHERE role = 'admin' AND NOT disabled AND instance_role_id IS NULL",
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by,
                                  granted_at, created_at)
         SELECT m.did, $1, NULL, true, 'operator', clock_timestamp(), clock_timestamp()
         FROM member m WHERE m.disabled
         ON CONFLICT (member_did, labeler_id) DO UPDATE SET disabled = true",
    )
    .bind(PRIMARY)
    .execute(&mut *conn)
    .await?;
    let disabled_moved = sqlx::query("UPDATE member SET disabled = false WHERE disabled")
        .execute(&mut *conn)
        .await?
        .rows_affected();
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, 'true'::jsonb, clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(MEMBERS_IMPORTED_KEY)
    .execute(&mut *conn)
    .await?;
    Ok(Some(MembersImported {
        roles,
        instance_admins,
        disabled_moved,
    }))
}

/// The member import on its own, for a database whose labeler 1 an earlier
/// binary imported without it: one transaction under the chain-tip lock,
/// with one `config_change` row, `members_imported`. `None` when it was
/// done.
///
/// # Errors
///
/// A database error; nothing is written then.
pub async fn import_members(pool: &PgPool) -> Result<Option<MembersImported>, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await?;
    let conn = tx.after_chain_tip()?;
    let Some(m) = import_members_in(conn).await? else {
        tx.rollback().await?;
        return Ok(None);
    };
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(PRIMARY),
            actor: "operator".into(),
            kind: "members_imported".into(),
            body: m.body(),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Some(m))
}

/// Whether an owner has an effective assignment on the primary.
///
/// # Errors
///
/// A database error.
pub async fn owner_on_primary(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM member_effective e JOIN role r ON r.id = e.instance_role_id
                        WHERE e.labeler_id = $1 AND r.built_in = 'owner')",
    )
    .bind(PRIMARY)
    .fetch_one(pool)
    .await
}

/// A difference between the database's primary pair and the TOML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairMismatch {
    /// `public` or `kryphocron`.
    pub side: &'static str,
    /// What the database holds (`did origin`).
    pub recorded: String,
    /// What the TOML names.
    pub configured: String,
}

/// Compare the database's primary pair with `[service]` and
/// `[kryphocron_labeler]`: `did` and `public_url` must match.
/// `None` when they do, or before the import.
///
/// # Errors
///
/// A database error.
pub async fn check_primary(
    pool: &PgPool,
    config: &Config,
) -> Result<Option<PairMismatch>, sqlx::Error> {
    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT side, did, origin FROM labeler_identity WHERE labeler_id = $1")
            .bind(PRIMARY)
            .fetch_all(pool)
            .await?;
    for (side, did, origin) in rows {
        let (name, want_did, want_origin) = if side == "kryphocron" {
            (
                "kryphocron",
                config.kryphocron_labeler.did.as_str(),
                config.kryphocron_labeler.public_url.as_str(),
            )
        } else {
            (
                "public",
                config.service.did.as_str(),
                config.service.public_url.as_str(),
            )
        };
        if did != want_did || origin != want_origin {
            return Ok(Some(PairMismatch {
                side: name,
                recorded: format!("{did} {origin}"),
                configured: format!("{want_did} {want_origin}"),
            }));
        }
    }
    Ok(None)
}

/// Log `labeler_config_superseded` for each TOML list file still set once
/// the database is the source.
pub fn log_superseded(config: &Config) {
    if let Some(p) = &config.reports.reasons_file {
        tracing::warn!(
            event = SUPERSEDED_EVENT,
            setting = "[reports] reasons_file",
            path = %p.display(),
            "the primary's reasons are in the database; this file is no longer read"
        );
    }
    if let Some(p) = &config.labels.definitions_file {
        tracing::warn!(
            event = SUPERSEDED_EVENT,
            setting = "[labels] definitions_file",
            path = %p.display(),
            "the primary's definitions are in the database; this file is no longer read"
        );
    }
}

/// What [`backfill`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Backfilled {
    /// Outbox account and record rows given `holders = {1}`.
    pub holders: u64,
    /// Outbox blob rows given `parents`.
    pub parents: u64,
    /// Re-index checks given `ask_as`.
    pub ask_as: u64,
    /// Whether the marker was already set (nothing was read).
    pub already: bool,
}

/// Whether the backfill has finished.
///
/// # Errors
///
/// A database error.
pub async fn backfilled(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let v: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
            .bind(BACKFILLED_KEY)
            .fetch_optional(pool)
            .await?;
    Ok(v == Some(serde_json::Value::Bool(true)))
}

/// The backfill (step 4), after the import: idempotent batches, then the
/// marker. Run before the listener binds, after the outgoing binary has stopped,
/// so nothing it writes can miss it.
///
/// # Errors
///
/// A database error; the batches already committed stay, and the next start
/// resumes.
pub async fn backfill(pool: &PgPool) -> Result<Backfilled, sqlx::Error> {
    let mut out = Backfilled::default();
    if backfilled(pool).await? {
        out.already = true;
        return Ok(out);
    }
    // The outbox, in id batches.
    let mut after = 0_i64;
    loop {
        let mut tx = crate::db::begin(pool).await?;
        let upto: Option<i64> = sqlx::query_scalar(
            "SELECT max(id) FROM (SELECT id FROM enforcement_outbox WHERE id > $1
                                  ORDER BY id LIMIT $2) b",
        )
        .bind(after)
        .bind(BACKFILL_BATCH)
        .fetch_one(&mut *tx)
        .await?;
        let Some(upto) = upto else {
            tx.rollback().await?;
            break;
        };
        out.holders += sqlx::query(
            "UPDATE enforcement_outbox SET holders = ARRAY[$3::bigint]
             WHERE id > $1 AND id <= $2 AND kind IN ('account', 'record') AND applied
               AND holders = '{}'",
        )
        .bind(after)
        .bind(upto)
        .bind(PRIMARY)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        out.parents += sqlx::query(
            "UPDATE enforcement_outbox
             SET parents = ARRAY(SELECT $3::bigint::text || ' ' || u
                                 FROM unnest(parent_uris) WITH ORDINALITY AS p (u, n)
                                 ORDER BY n)
             WHERE id > $1 AND id <= $2 AND kind = 'blob' AND parents = '{}'
               AND parent_uris <> '{}'",
        )
        .bind(after)
        .bind(upto)
        .bind(PRIMARY)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        after = upto;
    }
    // The re-index checks: the identity the routing function names.
    let pair: Vec<(String, i64)> =
        sqlx::query_as("SELECT side, id FROM labeler_identity WHERE labeler_id = $1")
            .bind(PRIMARY)
            .fetch_all(pool)
            .await?;
    let id_of = |side: &str| pair.iter().find(|(s, _)| s == side).map(|(_, id)| *id);
    if let (Some(public), Some(kryphocron)) = (id_of("public"), id_of("kryphocron")) {
        let mut after = 0_i64;
        loop {
            let mut tx = crate::db::begin(pool).await?;
            let rows: Vec<(i64, Option<String>)> = sqlx::query_as(
                "SELECT id, subject_uri FROM prism_reindex_check
                 WHERE id > $1 ORDER BY id LIMIT $2",
            )
            .bind(after)
            .bind(BACKFILL_BATCH)
            .fetch_all(&mut *tx)
            .await?;
            let Some((last, _)) = rows.last() else {
                tx.rollback().await?;
                break;
            };
            let last = *last;
            // A subject no identity serves gets no asker.
            let (ids, asks): (Vec<i64>, Vec<i64>) = rows
                .iter()
                .filter_map(|(id, uri)| {
                    let ask = match uri.as_deref().map(kind_for_uri) {
                        Some(Ok(LabelerKind::Kryphocron)) => kryphocron,
                        Some(Ok(LabelerKind::Public)) | None => public,
                        Some(Err(_)) => return None,
                    };
                    Some((*id, ask))
                })
                .unzip();
            out.ask_as += sqlx::query(
                "UPDATE prism_reindex_check c SET ask_as = ARRAY[v.ask]
                 FROM unnest($1::bigint[], $2::bigint[]) AS v (id, ask)
                 WHERE c.id = v.id AND c.ask_as = '{}'",
            )
            .bind(&ids)
            .bind(&asks)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            tx.commit().await?;
            after = last;
        }
    }
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, 'true'::jsonb, clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(BACKFILLED_KEY)
    .execute(pool)
    .await?;
    Ok(out)
}
