//! The key directory, its sidecars, and the key rows.
//!
//! - **The file rules are unchanged** ([`crate::auth::key`]): a key file is
//!   a 64-hex secp256k1 scalar, mode exactly `0600`, owned by the effective
//!   UID, never read from the environment.
//! - **The key directory** (`[labelers] key_dir`, [`KeyDir`]) must be a
//!   directory owned by the effective UID with mode `0700`. Otherwise cairn
//!   logs `labeler_key_dir_unusable`, still reads what it can, and writes
//!   nothing there: no generation, no sidecar ([`Access::ReadOnly`]).
//! - **Where each key lives.** The primary pair's imported keys stay at the
//!   TOML's `signing_key_path`s (their rows carry the marker `toml`, `n =
//!   0`); every generated key is `<identity uuid>-<n>.key` in `key_dir`
//!   ([`KeyFileName`]), and cairn loads a generated key only from `key_dir`
//!   by a name of exactly that pattern, so no row can point it elsewhere.
//! - **Sidecars**: `<identity uuid>.identity`, non-secret, per
//!   identity (the primary pair included): its uuid, DID, host and every
//!   generated key's `n`, file, public key and last state, never the TOML
//!   key. Written whole to a temporary file, `fsync`ed and renamed, mode
//!   `0600`. A missing one is written for every known identity at every
//!   start and before any generation ([`write_missing_sidecars`]); one is
//!   updated after each key file is written and read back and on each key
//!   state change ([`sync_sidecar`]).
//! - **Generation** ([`generate`]): the `generating` row is committed first,
//!   so the number is reserved; then the key (OS random source, a valid
//!   scalar), its file (`O_CREAT | O_EXCL`, `0600` from creation, `fsync`ed
//!   with the directory), the read-back through the loader, the sidecar,
//!   and the commit of the public key with the row's next state. A crash in
//!   between leaves an **orphan** `generating` row, which is never loaded
//!   and never "a newer key"; [`delete_orphan`] deletes its file before its
//!   row.
//! - **"A newer key exists"** ([`newer_files`]): a `key_dir` file of the
//!   identity's uuid that no row of that identity names (not even a
//!   `generating` or `dismissed` one) and whose `n` is above every row's.
//! - **The operator's remedies** ([`plan_adopt`] and [`adopt`], [`dismiss`],
//!   [`forget`]), which `cairn admin key` runs and the Keys screen will.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};

use super::registry::Side;
use super::{CONFIG_CHANNEL, notify};
use crate::auth::key::{KeyFileError, SigningKey, euid};
use crate::db::audit::{NewConfigChange, append_config_change};
use crate::db::{OrderedTx, TxError};

/// The log event of a key directory cairn cannot write.
pub const DIR_UNUSABLE_EVENT: &str = "labeler_key_dir_unusable";

/// A sidecar's file name suffix.
pub const SIDECAR_SUFFIX: &str = ".identity";

/// The imported TOML key's `file` marker.
pub const TOML_MARKER: &str = "toml";

/// How cairn may use the key directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    /// `[labelers] key_dir` is not set.
    Unset,
    /// A directory owned by the effective UID with mode `0700`.
    Usable,
    /// Readable, but not owned by the effective UID with mode `0700`:
    /// read, never written (why).
    ReadOnly(String),
    /// It cannot be read at all (why).
    Unreadable(String),
}

/// The key directory as this process found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDir {
    path: Option<PathBuf>,
    access: Access,
}

/// A `<identity uuid>-<n>.key` name, `n >= 1`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyFileName {
    /// The identity's uuid.
    pub uuid: String,
    /// The key's number.
    pub n: i32,
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        })
}

impl KeyFileName {
    /// Parse a file name of exactly the pattern (no `/`, no `..`, no
    /// leading zero, `n >= 1`).
    pub fn parse(name: &str) -> Option<Self> {
        let stem = name.strip_suffix(".key")?;
        let (uuid, n) = (stem.get(..36)?, stem.get(36..)?.strip_prefix('-')?);
        if !is_uuid(uuid) || n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: i32 = n.parse().ok()?;
        let parsed = Self {
            uuid: uuid.to_owned(),
            n,
        };
        (n >= 1 && parsed.file() == name).then_some(parsed)
    }

    /// The file name.
    pub fn file(&self) -> String {
        format!("{}-{}.key", self.uuid, self.n)
    }
}

/// One key as a sidecar records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarKey {
    /// Its number.
    pub n: i32,
    /// Its file name in `key_dir`.
    pub file: String,
    /// Its `did:key` (none while `generating`).
    pub public_key: Option<String>,
    /// Its last state.
    pub state: String,
}

/// An identity's sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sidecar {
    /// The identity's uuid.
    pub uuid: String,
    /// Its DID.
    pub did: String,
    /// Its origin's host.
    pub host: String,
    /// Every generated key (never the TOML key), by `n`.
    #[serde(default)]
    pub keys: Vec<SidecarKey>,
    /// `cairn admin key forget` marked it: a lost identity the operator
    /// has acknowledged; its host still answers `404`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forgotten: bool,
}

impl Sidecar {
    /// The recorded last state of `file`, if the sidecar lists it.
    pub fn state_of(&self, file: &str) -> Option<&str> {
        self.keys
            .iter()
            .find(|k| k.file == file)
            .map(|k| k.state.as_str())
    }
}

fn io_why(e: &std::io::Error) -> String {
    e.kind().to_string()
}

fn not_writable() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "the key directory is not usable for writing",
    )
}

impl KeyDir {
    /// Check `path` (`[labelers] key_dir`): whether it is a directory cairn
    /// can read, and whether it is owned by the effective UID with mode
    /// `0700`.
    pub fn open(path: Option<&Path>) -> Self {
        use std::os::unix::fs::MetadataExt;
        let Some(path) = path else {
            return Self {
                path: None,
                access: Access::Unset,
            };
        };
        let access = match std::fs::metadata(path) {
            Err(e) => Access::Unreadable(format!("{}: {}", path.display(), io_why(&e))),
            Ok(m) if !m.is_dir() => {
                Access::Unreadable(format!("{} is not a directory", path.display()))
            }
            Ok(m) => match std::fs::read_dir(path) {
                Err(e) => Access::Unreadable(format!("{}: {}", path.display(), io_why(&e))),
                Ok(_) if m.uid() != euid() => Access::ReadOnly(format!(
                    "{} is owned by uid {}, not this process's uid {}",
                    path.display(),
                    m.uid(),
                    euid()
                )),
                Ok(_) if m.mode() & 0o777 != 0o700 => Access::ReadOnly(format!(
                    "{} has mode {:o}; it must be exactly 700",
                    path.display(),
                    m.mode() & 0o777
                )),
                Ok(_) => Access::Usable,
            },
        };
        Self {
            path: Some(path.to_owned()),
            access,
        }
    }

    /// The configured path.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// How it may be used.
    pub fn access(&self) -> &Access {
        &self.access
    }

    /// Whether cairn reads it.
    pub fn readable(&self) -> bool {
        matches!(self.access, Access::Usable | Access::ReadOnly(_))
    }

    /// Whether cairn writes to it (generation, sidecars).
    pub fn writable(&self) -> bool {
        self.access == Access::Usable
    }

    /// Where the generated key `file` is, when it can be read and `file` is
    /// a key file name (never any other file).
    pub fn key_path(&self, file: &str) -> Option<PathBuf> {
        KeyFileName::parse(file)?;
        self.readable()
            .then(|| self.path.as_ref().map(|p| p.join(file)))?
    }

    fn dir(&self) -> std::io::Result<&Path> {
        match (&self.path, self.readable()) {
            (Some(p), true) => Ok(p),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "the key directory cannot be read",
            )),
        }
    }

    /// Every key file name in it.
    ///
    /// # Errors
    ///
    /// The directory cannot be read.
    pub fn key_files(&self) -> std::io::Result<Vec<KeyFileName>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(self.dir()?)? {
            if let Some(k) = entry?.file_name().to_str().and_then(KeyFileName::parse) {
                out.push(k);
            }
        }
        out.sort();
        Ok(out)
    }

    fn sidecar_path(&self, uuid: &str) -> std::io::Result<PathBuf> {
        Ok(self.dir()?.join(format!("{uuid}{SIDECAR_SUFFIX}")))
    }

    /// Read one sidecar file. A sidecar is not secret: one whose mode or
    /// owner breaks the file rules is still read (it only ever makes a
    /// host answer `404`), and the break is logged.
    fn read_sidecar_file(path: &Path) -> Option<Sidecar> {
        use std::os::unix::fs::MetadataExt;
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(event = "labeler_sidecar_unreadable", path = %path.display(), error = %io_why(&e));
                return None;
            }
        };
        if let Ok(m) = std::fs::metadata(path)
            && (m.mode() & 0o777 != 0o600 || m.uid() != euid())
        {
            tracing::warn!(
                event = "labeler_sidecar_file_rules",
                path = %path.display(),
                mode = format!("{:o}", m.mode() & 0o777),
                "a sidecar should be mode 600 and owned by cairn's user"
            );
        }
        match serde_json::from_slice::<Sidecar>(&bytes) {
            Ok(s) if is_uuid(&s.uuid) => Some(s),
            _ => {
                tracing::warn!(event = "labeler_sidecar_unreadable", path = %path.display(), error = "not a sidecar");
                None
            }
        }
    }

    /// The sidecar of identity `uuid`, if one exists.
    ///
    /// # Errors
    ///
    /// The directory cannot be read.
    pub fn read_sidecar(&self, uuid: &str) -> std::io::Result<Option<Sidecar>> {
        let path = self.sidecar_path(uuid)?;
        if !path.exists() {
            return Ok(None);
        }
        Ok(Self::read_sidecar_file(&path).filter(|s| s.uuid == uuid))
    }

    /// Every sidecar in it (one that cannot be parsed is logged and left
    /// out).
    ///
    /// # Errors
    ///
    /// The directory cannot be read.
    pub fn sidecars(&self) -> std::io::Result<Vec<Sidecar>> {
        let dir = self.dir()?;
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(uuid) = name.to_str().and_then(|n| n.strip_suffix(SIDECAR_SUFFIX)) else {
                continue;
            };
            if !is_uuid(uuid) {
                continue;
            }
            if let Some(s) = Self::read_sidecar_file(&entry.path()).filter(|s| s.uuid == uuid) {
                out.push(s);
            }
        }
        out.sort_by(|a, b| a.uuid.cmp(&b.uuid));
        Ok(out)
    }

    /// `fsync` the directory itself (after a create, rename or delete).
    fn sync(&self) -> std::io::Result<()> {
        std::fs::File::open(self.dir()?)?.sync_all()
    }

    /// Write `sidecar` whole: a new temporary file (mode `0600`), `fsync`ed,
    /// renamed over the old one, then the directory `fsync`ed, so it is
    /// never half-written.
    ///
    /// # Errors
    ///
    /// The directory is not usable for writing, or an I/O error.
    pub fn write_sidecar(&self, sidecar: &Sidecar) -> std::io::Result<()> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        if !self.writable() || !is_uuid(&sidecar.uuid) {
            return Err(not_writable());
        }
        let dir = self.dir()?;
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dir.join(format!(
            ".{}{SIDECAR_SUFFIX}.{}-{n}.tmp",
            sidecar.uuid,
            std::process::id()
        ));
        let body = serde_json::to_vec_pretty(sidecar).map_err(std::io::Error::other)?;
        fn write(tmp: &Path, body: &[u8], to: &Path) -> std::io::Result<()> {
            use std::io::Write as _;
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(tmp)?;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            f.write_all(body)?;
            f.sync_all()?;
            std::fs::rename(tmp, to)
        }
        let written = write(&tmp, &body, &self.sidecar_path(&sidecar.uuid)?);
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written?;
        self.sync()
    }

    /// Delete identity `uuid`'s key files, then its sidecar (a deleted
    /// draft).
    ///
    /// # Errors
    ///
    /// The directory is not usable for writing, or an I/O error.
    pub fn remove_identity(&self, uuid: &str) -> std::io::Result<()> {
        if !self.writable() {
            return Err(not_writable());
        }
        let dir = self.dir()?.to_owned();
        for k in self.key_files()?.into_iter().filter(|k| k.uuid == uuid) {
            std::fs::remove_file(dir.join(k.file()))?;
        }
        match std::fs::remove_file(self.sidecar_path(uuid)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        self.sync()
    }

    fn remove_key_file(&self, file: &str) -> std::io::Result<()> {
        if !self.writable() || KeyFileName::parse(file).is_none() {
            return Err(not_writable());
        }
        match std::fs::remove_file(self.dir()?.join(file)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        self.sync()
    }
}

/// One `labeler_identity` row, as the key code reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRow {
    /// `labeler_identity.id`.
    pub id: i64,
    /// Its uuid.
    pub uuid: String,
    /// Its labeler.
    pub labeler_id: i64,
    /// Which identity of its labeler.
    pub side: Side,
    /// Its DID.
    pub did: String,
    /// Its host.
    pub host: String,
    /// `cairn_web`, `external_web` or `plc`.
    pub doc_mode: String,
}

/// One `labeler_key` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRow {
    /// `labeler_key.id`.
    pub id: i64,
    /// Its identity.
    pub identity_id: i64,
    /// Its number (0 for the imported TOML key).
    pub n: i32,
    /// Its file name, or [`TOML_MARKER`].
    pub file: String,
    /// Its `did:key` (none while `generating`).
    pub public_key: Option<String>,
    /// Its state.
    pub state: String,
}

const IDENTITY_COLUMNS: &str = "id, uuid::text, labeler_id, side, did, host, doc_mode";

type IdentityTuple = (i64, String, i64, String, String, String, String);

fn identity_of(t: IdentityTuple) -> Result<IdentityRow, sqlx::Error> {
    let side =
        Side::parse(&t.3).ok_or_else(|| sqlx::Error::Decode(format!("side {:?}", t.3).into()))?;
    Ok(IdentityRow {
        id: t.0,
        uuid: t.1,
        labeler_id: t.2,
        side,
        did: t.4,
        host: t.5,
        doc_mode: t.6,
    })
}

/// Every identity, by id.
///
/// # Errors
///
/// A database error.
pub async fn identities(conn: &mut PgConnection) -> Result<Vec<IdentityRow>, sqlx::Error> {
    let rows: Vec<IdentityTuple> = sqlx::query_as(&format!(
        "SELECT {IDENTITY_COLUMNS} FROM labeler_identity ORDER BY id"
    ))
    .fetch_all(conn)
    .await?;
    rows.into_iter().map(identity_of).collect()
}

/// The identity whose DID is `did`.
///
/// # Errors
///
/// A database error.
pub async fn identity_by_did(
    conn: &mut PgConnection,
    did: &str,
) -> Result<Option<IdentityRow>, sqlx::Error> {
    let row: Option<IdentityTuple> = sqlx::query_as(&format!(
        "SELECT {IDENTITY_COLUMNS} FROM labeler_identity WHERE did = $1"
    ))
    .bind(did)
    .fetch_optional(conn)
    .await?;
    row.map(identity_of).transpose()
}

async fn identity_by_id(
    conn: &mut PgConnection,
    id: i64,
) -> Result<Option<IdentityRow>, sqlx::Error> {
    let row: Option<IdentityTuple> = sqlx::query_as(&format!(
        "SELECT {IDENTITY_COLUMNS} FROM labeler_identity WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await?;
    row.map(identity_of).transpose()
}

type KeyTuple = (i64, i64, i32, String, Option<String>, String);

/// Every key row, by identity then `n`.
///
/// # Errors
///
/// A database error.
pub async fn all_key_rows(conn: &mut PgConnection) -> Result<Vec<KeyRow>, sqlx::Error> {
    key_rows_where(conn, None).await
}

/// Identity `identity_id`'s key rows, by `n`.
///
/// # Errors
///
/// A database error.
pub async fn key_rows(
    conn: &mut PgConnection,
    identity_id: i64,
) -> Result<Vec<KeyRow>, sqlx::Error> {
    key_rows_where(conn, Some(identity_id)).await
}

async fn key_rows_where(
    conn: &mut PgConnection,
    identity_id: Option<i64>,
) -> Result<Vec<KeyRow>, sqlx::Error> {
    let rows: Vec<KeyTuple> = sqlx::query_as(
        "SELECT id, identity_id, n, file, public_key, state FROM labeler_key
         WHERE $1::bigint IS NULL OR identity_id = $1
         ORDER BY identity_id, n",
    )
    .bind(identity_id)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, identity_id, n, file, public_key, state)| KeyRow {
            id,
            identity_id,
            n,
            file,
            public_key,
            state,
        })
        .collect())
}

/// The "newer key exists" rule: the files of `uuid` in `files` that
/// no row in `rows` (the identity's, every state) names and whose `n` is
/// above every row's (an identity with no row counts every file).
pub fn newer_files(uuid: &str, rows: &[KeyRow], files: &[KeyFileName]) -> Vec<String> {
    let top = rows.iter().map(|r| r.n).max();
    files
        .iter()
        .filter(|f| f.uuid == uuid)
        .filter(|f| top.is_none_or(|t| f.n > t))
        .map(KeyFileName::file)
        .filter(|name| rows.iter().all(|r| r.file != *name))
        .collect()
}

/// `existing` (the sidecar on disk, if any) brought up to date with the
/// identity's rows: every generated row's entry replaced by the row, every
/// entry no row names kept (a key this database does not know).
pub fn merged_sidecar(
    existing: Option<Sidecar>,
    identity: &IdentityRow,
    rows: &[KeyRow],
) -> Sidecar {
    let mut keys: BTreeMap<String, SidecarKey> = existing
        .map(|s| s.keys.into_iter().map(|k| (k.file.clone(), k)).collect())
        .unwrap_or_default();
    for r in rows.iter().filter(|r| r.file != TOML_MARKER) {
        keys.insert(
            r.file.clone(),
            SidecarKey {
                n: r.n,
                file: r.file.clone(),
                public_key: r.public_key.clone(),
                state: r.state.clone(),
            },
        );
    }
    let mut keys: Vec<SidecarKey> = keys.into_values().collect();
    keys.sort_by_key(|k| k.n);
    Sidecar {
        uuid: identity.uuid.clone(),
        did: identity.did.clone(),
        host: identity.host.clone(),
        keys,
        forgotten: false,
    }
}

/// Write the sidecar of every identity that has none (at every start
/// and before any generation). Returns how many were written; nothing when
/// the directory is not writable.
///
/// # Errors
///
/// A database or I/O error.
pub async fn write_missing_sidecars(pool: &PgPool, dir: &KeyDir) -> Result<usize, KeyError> {
    if !dir.writable() {
        return Ok(0);
    }
    let mut conn = pool.acquire().await?;
    let mut written = 0;
    for identity in identities(&mut conn).await? {
        if dir.read_sidecar(&identity.uuid)?.is_none() {
            let rows = key_rows(&mut conn, identity.id).await?;
            dir.write_sidecar(&merged_sidecar(None, &identity, &rows))?;
            written += 1;
        }
    }
    Ok(written)
}

/// Rewrite identity `identity_id`'s sidecar from its row and key rows,
/// keeping the entries of keys this database does not know (after
/// each key state change, and whenever a draft's DID or host is edited).
///
/// # Errors
///
/// The directory is not usable for writing, no such identity, or a
/// database or I/O error.
pub async fn sync_sidecar(pool: &PgPool, dir: &KeyDir, identity_id: i64) -> Result<(), KeyError> {
    let mut conn = pool.acquire().await?;
    let identity = identity_by_id(&mut conn, identity_id)
        .await?
        .ok_or_else(|| KeyError::Refused(format!("no identity {identity_id}")))?;
    let rows = key_rows(&mut conn, identity.id).await?;
    let existing = dir.read_sidecar(&identity.uuid)?;
    dir.write_sidecar(&merged_sidecar(existing, &identity, &rows))?;
    Ok(())
}

/// A key operation's failure.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The key directory cannot be written (or read) for this.
    #[error("the key directory is not usable: {0}")]
    DirUnusable(String),
    /// No identity has this DID.
    #[error("no labeler identity has the DID {0}")]
    NoIdentity(String),
    /// The operation is refused, with why.
    #[error("{0}")]
    Refused(String),
    /// A key file could not be loaded.
    #[error(transparent)]
    KeyFile(#[from] KeyFileError),
    /// An I/O error.
    #[error("key directory: {0}")]
    Io(String),
    /// A database or lock-order error.
    #[error(transparent)]
    Tx(#[from] TxError),
}

impl From<sqlx::Error> for KeyError {
    fn from(e: sqlx::Error) -> Self {
        Self::Tx(TxError::Db(e))
    }
}

impl From<crate::db::txn::LockOrderError> for KeyError {
    fn from(e: crate::db::txn::LockOrderError) -> Self {
        Self::Tx(TxError::Order(e))
    }
}

impl From<std::io::Error> for KeyError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

fn dir_why(dir: &KeyDir) -> String {
    match dir.access() {
        Access::Unset => "[labelers] key_dir is not set".to_owned(),
        Access::Usable => "usable".to_owned(),
        Access::ReadOnly(why) | Access::Unreadable(why) => why.clone(),
    }
}

/// A new key's state after generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewState {
    /// A rotation's new key.
    Pending,
    /// The first key of an identity with no active key.
    Active,
}

impl NewState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
        }
    }
}

/// A generated key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generated {
    /// Its row.
    pub key_id: i64,
    /// Its number.
    pub n: i32,
    /// Its file name.
    pub file: String,
    /// Its `did:key`.
    pub public_key: String,
}

async fn now(conn: &mut PgConnection) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(conn)
        .await
}

/// Reserve the next number of `identity` with a committed `generating` row:
/// above every row's `n` and every `key_dir` file's of
/// its uuid, so a newer key from before a restore is never overwritten.
async fn reserve(
    pool: &PgPool,
    dir: &KeyDir,
    identity: &IdentityRow,
    state: NewState,
) -> Result<KeyRow, KeyError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT 1 FROM labeler_identity WHERE id = $1 FOR UPDATE")
        .bind(identity.id)
        .execute(&mut *tx)
        .await?;
    let rows = key_rows(&mut tx, identity.id).await?;
    if state == NewState::Active && rows.iter().any(|r| r.state == "active") {
        return Err(KeyError::Refused(format!(
            "{} already has an active key",
            identity.did
        )));
    }
    let files = dir.key_files()?;
    let n = rows
        .iter()
        .map(|r| r.n)
        .chain(
            files
                .iter()
                .filter(|f| f.uuid == identity.uuid)
                .map(|f| f.n),
        )
        .max()
        .unwrap_or(0)
        + 1;
    let file = KeyFileName {
        uuid: identity.uuid.clone(),
        n,
    }
    .file();
    let at = now(&mut tx).await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO labeler_key (identity_id, n, file, state, created_at)
         VALUES ($1, $2, $3, 'generating', $4) RETURNING id",
    )
    .bind(identity.id)
    .bind(n)
    .bind(&file)
    .bind(at)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(KeyRow {
        id,
        identity_id: identity.id,
        n,
        file,
        public_key: None,
        state: "generating".to_owned(),
    })
}

/// Generate a key for identity `identity_id` into `dir` (module
/// docs), ending in `state`. `actor` is the audit
/// row's actor.
///
/// # Errors
///
/// The directory is not writable; no such identity; `Active` asked for an
/// identity with an active key; an I/O, key-file or database error (after
/// the reservation, the `generating` row stays as an orphan).
pub async fn generate(
    pool: &PgPool,
    dir: &KeyDir,
    identity_id: i64,
    state: NewState,
    actor: &str,
) -> Result<Generated, KeyError> {
    if !dir.writable() {
        return Err(KeyError::DirUnusable(dir_why(dir)));
    }
    let identity = {
        let mut conn = pool.acquire().await?;
        identity_by_id(&mut conn, identity_id)
            .await?
            .ok_or_else(|| KeyError::Refused(format!("no identity {identity_id}")))?
    };
    // A missing sidecar first, so the identity is known to the key
    // directory before any of its key files exists.
    if dir.read_sidecar(&identity.uuid)?.is_none() {
        sync_sidecar(pool, dir, identity.id).await?;
    }
    let row = reserve(pool, dir, &identity, state).await?;
    let path = dir
        .key_path(&row.file)
        .ok_or_else(|| KeyError::DirUnusable(dir_why(dir)))?;
    let key = SigningKey::generate();
    key.write_new(&path)?;
    dir.sync()?;
    // Read back through the loader, under every file rule.
    let loaded = SigningKey::load(&path)?;
    let public_key = key.did_key();
    if loaded.did_key() != public_key {
        return Err(KeyError::Refused(format!(
            "{} does not read back as the key written",
            row.file
        )));
    }
    drop((key, loaded));
    // The sidecar before the commit.
    let mut sidecar = merged_sidecar(dir.read_sidecar(&identity.uuid)?, &identity, &[]);
    sidecar.keys.retain(|k| k.file != row.file);
    sidecar.keys.push(SidecarKey {
        n: row.n,
        file: row.file.clone(),
        public_key: Some(public_key.clone()),
        state: state.as_str().to_owned(),
    });
    sidecar.keys.sort_by_key(|k| k.n);
    dir.write_sidecar(&sidecar)?;

    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await?;
    let at = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    let updated = sqlx::query(
        "UPDATE labeler_key
         SET public_key = $2, state = $3,
             activated_at = CASE WHEN $3 = 'active' THEN $4 END
         WHERE id = $1 AND state = 'generating'",
    )
    .bind(row.id)
    .bind(&public_key)
    .bind(state.as_str())
    .bind(at)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if updated != 1 {
        tx.rollback().await?;
        return Err(KeyError::Refused(format!(
            "the reserved row of {} is gone",
            row.file
        )));
    }
    notify(conn, identity.labeler_id).await?;
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(identity.labeler_id),
            actor: actor.to_owned(),
            kind: "key_generated".into(),
            body: serde_json::json!({
                "did": identity.did,
                "n": row.n,
                "file": row.file,
                "publicKey": public_key,
                "state": state.as_str(),
            }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Generated {
        key_id: row.id,
        n: row.n,
        file: row.file,
        public_key,
    })
}

/// Delete the orphan `generating` row `key_id`: its file first, then
/// its sidecar entry, then its row, so the file never outlives the row and
/// looks like "a newer key".
///
/// # Errors
///
/// The directory is not writable; the row is not an orphan; an I/O or
/// database error.
pub async fn delete_orphan(pool: &PgPool, dir: &KeyDir, key_id: i64) -> Result<(), KeyError> {
    if !dir.writable() {
        return Err(KeyError::DirUnusable(dir_why(dir)));
    }
    let mut conn = pool.acquire().await?;
    let row: Option<(i64, String, String)> =
        sqlx::query_as("SELECT identity_id, file, state FROM labeler_key WHERE id = $1")
            .bind(key_id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((identity_id, file, state)) = row else {
        return Err(KeyError::Refused(format!("no key row {key_id}")));
    };
    if state != "generating" {
        return Err(KeyError::Refused(format!(
            "key row {key_id} is {state}, not an orphan"
        )));
    }
    dir.remove_key_file(&file)?;
    if let Some(identity) = identity_by_id(&mut conn, identity_id).await?
        && let Some(mut s) = dir.read_sidecar(&identity.uuid)?
    {
        s.keys.retain(|k| k.file != file);
        dir.write_sidecar(&s)?;
    }
    sqlx::query("DELETE FROM labeler_key WHERE id = $1 AND state = 'generating'")
        .bind(key_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// What `adopt` would do, checked before anything is written.
#[derive(Debug)]
pub struct AdoptPlan {
    /// The identity.
    pub identity: IdentityRow,
    /// The file.
    pub file: KeyFileName,
    /// Its `did:key`.
    pub public_key: String,
    /// A `discarded` or `dismissed` row of the file, reused.
    pub reuse: Option<KeyRow>,
    /// The file is already the active key: nothing to do.
    pub already_active: bool,
    /// Why the operator must confirm (the sidecar does not record the
    /// file's last state as `active`), if they must.
    pub warning: Option<String>,
}

/// The key file name `file` of identity `identity` (a bare name in
/// `key_dir`), refused unless it is one.
fn own_file(identity: &IdentityRow, file: &str) -> Result<KeyFileName, KeyError> {
    let parsed = KeyFileName::parse(file).ok_or_else(|| {
        KeyError::Refused(format!(
            "{file} is not a key file name (<identity uuid>-<n>.key)"
        ))
    })?;
    if parsed.uuid != identity.uuid {
        return Err(KeyError::Refused(format!(
            "{file} is not a key of {} (its uuid is {})",
            identity.did, identity.uuid
        )));
    }
    Ok(parsed)
}

fn load_from(dir: &KeyDir, file: &KeyFileName) -> Result<SigningKey, KeyError> {
    let path = dir
        .key_path(&file.file())
        .ok_or_else(|| KeyError::DirUnusable(dir_why(dir)))?;
    Ok(SigningKey::load(&path)?)
}

/// Check an Adopt of `file` for `did`: the file is
/// the identity's, in `key_dir`, loads under the file rules, and is not a
/// key any other row holds; a row of the file is reused only when it is
/// `discarded` or `dismissed`.
///
/// # Errors
///
/// [`KeyError::NoIdentity`], [`KeyError::Refused`] with why, the key file
/// refused, or a database error.
pub async fn plan_adopt(
    pool: &PgPool,
    dir: &KeyDir,
    did: &str,
    file: &str,
) -> Result<AdoptPlan, KeyError> {
    let mut conn = pool.acquire().await?;
    let identity = identity_by_did(&mut conn, did)
        .await?
        .ok_or_else(|| KeyError::NoIdentity(did.to_owned()))?;
    let name = own_file(&identity, file)?;
    let public_key = load_from(dir, &name)?.did_key();
    let rows = key_rows(&mut conn, identity.id).await?;
    let mut reuse = None;
    let mut already_active = false;
    if let Some(row) = rows.iter().find(|r| r.file == name.file()) {
        if row.public_key.as_deref() != Some(public_key.as_str()) {
            return Err(KeyError::Refused(format!(
                "{} does not hold the key its row records",
                row.file
            )));
        }
        match row.state.as_str() {
            "discarded" | "dismissed" => reuse = Some(row.clone()),
            "active" => already_active = true,
            other => {
                return Err(KeyError::Refused(format!(
                    "{} is {other}; only a key the database does not know, or a discarded or dismissed one, can be adopted",
                    row.file
                )));
            }
        }
    }
    let held: Option<i64> = sqlx::query_scalar("SELECT id FROM labeler_key WHERE public_key = $1")
        .bind(&public_key)
        .fetch_optional(&mut *conn)
        .await?;
    if held.is_some_and(|id| reuse.as_ref().is_none_or(|r| r.id != id)) && !already_active {
        return Err(KeyError::Refused(format!(
            "{} holds a key another key row already records",
            name.file()
        )));
    }
    let warning = match dir.read_sidecar(&identity.uuid)? {
        Some(s) => match s.state_of(&name.file()) {
            Some("active") => None,
            Some(state) => Some(format!(
                "the sidecar records {} as last {state}, not active: it is probably not the key the published document names",
                name.file()
            )),
            None => Some(format!(
                "the sidecar does not list {}: its last state is unknown",
                name.file()
            )),
        },
        None => Some(format!(
            "{} has no sidecar: the last state of {} is unknown",
            identity.did,
            name.file()
        )),
    };
    Ok(AdoptPlan {
        identity,
        file: name,
        public_key,
        reuse,
        already_active,
        warning,
    })
}

/// What [`adopt`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adopted {
    /// The keys retired (the identity's active key, if any).
    pub retired: Vec<String>,
    /// The pending keys discarded.
    pub discarded: Vec<String>,
}

/// Adopt `plan`'s key: one transaction under the chain-tip lock
/// writes or updates its row as `active`, retires any other active key of
/// the identity, discards its pending key and clears any stale rotation
/// hold, and writes a `config_change` row; then the sidecar. (The in-place
/// re-sign that Adopt starts is the rotation's.)
///
/// # Errors
///
/// A database error; nothing is written then.
pub async fn adopt(
    pool: &PgPool,
    dir: &KeyDir,
    plan: &AdoptPlan,
    actor: &str,
) -> Result<Adopted, KeyError> {
    if plan.already_active {
        return Ok(Adopted {
            retired: Vec::new(),
            discarded: Vec::new(),
        });
    }
    let identity = &plan.identity;
    let file = plan.file.file();
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await?;
    let at = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    sqlx::query("SELECT 1 FROM labeler_identity WHERE id = $1 FOR UPDATE")
        .bind(identity.id)
        .execute(&mut *conn)
        .await?;
    let retired: Vec<String> = sqlx::query_scalar(
        "UPDATE labeler_key SET state = 'retired', retired_at = $2
         WHERE identity_id = $1 AND state = 'active' RETURNING file",
    )
    .bind(identity.id)
    .bind(at)
    .fetch_all(&mut *conn)
    .await?;
    let discarded: Vec<String> = sqlx::query_scalar(
        "UPDATE labeler_key SET state = 'discarded'
         WHERE identity_id = $1 AND state = 'pending' RETURNING file",
    )
    .bind(identity.id)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE labeler_identity SET rotation_held_since = NULL, rotation_plc_op = NULL
         WHERE id = $1",
    )
    .bind(identity.id)
    .execute(&mut *conn)
    .await?;
    let written = match &plan.reuse {
        Some(row) => sqlx::query(
            "UPDATE labeler_key SET state = 'active', activated_at = $2, retired_at = NULL
             WHERE id = $1 AND state IN ('discarded', 'dismissed') AND public_key = $3",
        )
        .bind(row.id)
        .bind(at)
        .bind(&plan.public_key)
        .execute(&mut *conn)
        .await?
        .rows_affected(),
        None => sqlx::query(
            "INSERT INTO labeler_key (identity_id, n, file, public_key, state, created_at,
                                      activated_at)
             VALUES ($1, $2, $3, $4, 'active', $5, $5)",
        )
        .bind(identity.id)
        .bind(plan.file.n)
        .bind(&file)
        .bind(&plan.public_key)
        .bind(at)
        .execute(&mut *conn)
        .await?
        .rows_affected(),
    };
    if written != 1 {
        tx.rollback().await?;
        return Err(KeyError::Refused(format!(
            "{file} changed while it was being adopted; run the command again"
        )));
    }
    notify(conn, identity.labeler_id).await?;
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(identity.labeler_id),
            actor: actor.to_owned(),
            kind: "key_adopted".into(),
            body: serde_json::json!({
                "did": identity.did,
                "n": plan.file.n,
                "file": file,
                "publicKey": plan.public_key,
                "retired": retired,
                "discarded": discarded,
            }),
        },
    )
    .await?;
    tx.commit().await?;
    sync_sidecar_softly(pool, dir, identity.id).await;
    Ok(Adopted { retired, discarded })
}

/// Rewrite a sidecar after a committed change; a failure is logged (the
/// next start writes a missing one, and a later change rewrites it).
async fn sync_sidecar_softly(pool: &PgPool, dir: &KeyDir, identity_id: i64) {
    if !dir.writable() {
        return;
    }
    if let Err(e) = sync_sidecar(pool, dir, identity_id).await {
        tracing::warn!(event = "labeler_sidecar_write_failed", identity = identity_id, error = %e);
    }
}

/// Dismiss `file` for `did`: a `dismissed` row with its name and
/// public key (and a `config_change` row), so it no longer blocks after a
/// restart; the file is kept.
///
/// # Errors
///
/// [`KeyError::NoIdentity`], [`KeyError::Refused`] (a file a row already
/// names, or a key another row holds), the key file refused, or a database
/// error.
pub async fn dismiss(
    pool: &PgPool,
    dir: &KeyDir,
    did: &str,
    file: &str,
    actor: &str,
) -> Result<(), KeyError> {
    let identity = {
        let mut conn = pool.acquire().await?;
        identity_by_did(&mut conn, did)
            .await?
            .ok_or_else(|| KeyError::NoIdentity(did.to_owned()))?
    };
    let name = own_file(&identity, file)?;
    let public_key = load_from(dir, &name)?.did_key();
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await?;
    let at = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    let named: Option<String> =
        sqlx::query_scalar("SELECT state FROM labeler_key WHERE identity_id = $1 AND file = $2")
            .bind(identity.id)
            .bind(name.file())
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(state) = named {
        tx.rollback().await?;
        return Err(KeyError::Refused(format!(
            "{} is already known to the database ({state})",
            name.file()
        )));
    }
    let held: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM labeler_key WHERE public_key = $1)")
            .bind(&public_key)
            .fetch_one(&mut *conn)
            .await?;
    if held {
        tx.rollback().await?;
        return Err(KeyError::Refused(format!(
            "{} holds a key another key row already records",
            name.file()
        )));
    }
    sqlx::query(
        "INSERT INTO labeler_key (identity_id, n, file, public_key, state, created_at)
         VALUES ($1, $2, $3, $4, 'dismissed', $5)",
    )
    .bind(identity.id)
    .bind(name.n)
    .bind(name.file())
    .bind(&public_key)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    notify(conn, identity.labeler_id).await?;
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(identity.labeler_id),
            actor: actor.to_owned(),
            kind: "key_dismissed".into(),
            body: serde_json::json!({
                "did": identity.did,
                "n": name.n,
                "file": name.file(),
                "publicKey": public_key,
            }),
        },
    )
    .await?;
    tx.commit().await?;
    sync_sidecar_softly(pool, dir, identity.id).await;
    Ok(())
}

/// Forget the lost identity `did`: its sidecar is marked
/// `forgotten`, so the status header stops naming it while its host keeps
/// answering `404`. Refused for a DID the database knows.
///
/// # Errors
///
/// [`KeyError::Refused`] (a known DID, no sidecar names it), the directory
/// not writable, or a database or I/O error.
pub async fn forget(pool: &PgPool, dir: &KeyDir, did: &str) -> Result<Sidecar, KeyError> {
    let mut conn = pool.acquire().await?;
    if identity_by_did(&mut conn, did).await?.is_some() {
        return Err(KeyError::Refused(format!(
            "{did} is an identity this database knows, not a lost one"
        )));
    }
    if !dir.writable() {
        return Err(KeyError::DirUnusable(dir_why(dir)));
    }
    let mut sidecar = dir
        .sidecars()?
        .into_iter()
        .find(|s| s.did == did)
        .ok_or_else(|| KeyError::Refused(format!("no sidecar in key_dir names {did}")))?;
    sidecar.forgotten = true;
    dir.write_sidecar(&sidecar)?;
    // A running `cairn serve` re-reads the key directory.
    sqlx::query("SELECT pg_notify($1, 'keys')")
        .bind(CONFIG_CHANNEL)
        .execute(&mut *conn)
        .await?;
    Ok(sidecar)
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;
