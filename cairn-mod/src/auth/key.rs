//! The label signing key: a file, loaded once at startup.
//!
//! - The file's mode must be exactly `0600` and its owner the effective UID;
//!   anything else refuses the start.
//! - The key never comes from the environment: `CAIRN_SIGNING_KEY` set is a
//!   startup error (checked here and by the config loader).
//! - The file holds the 32-byte secp256k1 scalar as 64 hex characters, with
//!   optional surrounding whitespace.
//! - The bytes are never printed (`Debug` is redacted), never serialized, and
//!   are zeroed on drop; intermediate buffers are zeroed before return.
//!
//! There are two label keys, one per labeler, each in
//! its own file under these rules: `[service] signing_key_path` signs the
//! public labeler's labels (its DID document's `#atproto_label` key) and
//! cairn's outbound service JWTs; `[kryphocron_labeler]
//! signing_key_path` signs the kryphocron twin's labels and nothing else.

use std::fmt;
use std::path::{Path, PathBuf};

use proto_blue::crypto::{K256Keypair, Keypair as _, Signer as _, format_did_key, format_multikey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::config::SIGNING_KEY_ENV;

/// Why a key file was refused.
#[derive(Debug, Clone, thiserror::Error)]
pub enum KeyFileError {
    /// `CAIRN_SIGNING_KEY` is set.
    #[error("{SIGNING_KEY_ENV} is set; the signing key must be a file")]
    EnvironmentSet,
    /// The setting that names the file is not set.
    #[error("{setting} is not set")]
    NotConfigured {
        /// The setting.
        setting: &'static str,
    },
    /// The file or its metadata could not be read.
    #[error("cannot read signing key file {path}: {kind}")]
    Io {
        /// The path.
        path: PathBuf,
        /// The I/O error kind.
        kind: std::io::ErrorKind,
    },
    /// The mode is not exactly `0600`.
    #[error("signing key file {path} has mode {mode:o}; it must be exactly 600")]
    Mode {
        /// The path.
        path: PathBuf,
        /// The permission bits found.
        mode: u32,
    },
    /// The file is not owned by the effective UID.
    #[error("signing key file {path} is owned by uid {owner}, not this process's uid {euid}")]
    Owner {
        /// The path.
        path: PathBuf,
        /// The file's owner.
        owner: u32,
        /// The process's effective UID.
        euid: u32,
    },
    /// The contents are not hex.
    #[error("signing key file {path} is not 64 hex characters")]
    NotHex {
        /// The path.
        path: PathBuf,
    },
    /// The contents decode to the wrong length.
    #[error("signing key file {path} decodes to {got} bytes; expected 32")]
    WrongLength {
        /// The path.
        path: PathBuf,
        /// The decoded length.
        got: usize,
    },
    /// The 32 bytes are not a valid secp256k1 scalar.
    #[error("signing key file {path} does not hold a valid secp256k1 key")]
    InvalidKey {
        /// The path.
        path: PathBuf,
    },
}

/// The secp256k1 label and service-auth signing key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SigningKey([u8; 32]);

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey(<redacted>)")
    }
}

/// The file mode and owner rule above, on the values read from the file
/// (every secret file cairn reads keeps it).
pub(crate) fn check_mode_and_owner(
    path: &Path,
    mode: u32,
    owner: u32,
    euid: u32,
) -> Result<(), KeyFileError> {
    if mode & 0o777 != 0o600 {
        return Err(KeyFileError::Mode {
            path: path.to_owned(),
            mode: mode & 0o777,
        });
    }
    if owner != euid {
        return Err(KeyFileError::Owner {
            path: path.to_owned(),
            owner,
            euid,
        });
    }
    Ok(())
}

/// The effective UID (secret files must be owned by it).
#[allow(unsafe_code)]
pub(crate) fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

impl SigningKey {
    /// Wrap raw key bytes (tests and the loader). The bytes must be a valid
    /// secp256k1 scalar for signing to succeed.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Load the key from `path`, enforcing every rule in the module docs.
    ///
    /// # Errors
    ///
    /// Any [`KeyFileError`]; `cairn serve` refuses to start on each.
    pub fn load(path: &Path) -> Result<Self, KeyFileError> {
        Self::load_with_env(path, &|n| std::env::var_os(n).is_some())
    }

    fn load_with_env(path: &Path, env_set: &dyn Fn(&str) -> bool) -> Result<Self, KeyFileError> {
        if env_set(SIGNING_KEY_ENV) {
            return Err(KeyFileError::EnvironmentSet);
        }
        let key = Self(read_secret_file(path)?);
        if K256Keypair::from_private_key(&key.0).is_err() {
            return Err(KeyFileError::InvalidKey {
                path: path.to_owned(),
            });
        }
        Ok(key)
    }

    /// A key from 64 hex characters (surrounding whitespace allowed), or
    /// `None` when they are not a valid secp256k1 scalar. Every buffer is
    /// zeroed.
    pub fn from_hex(text: &str) -> Option<Self> {
        let mut decoded = hex::decode(text.trim()).ok()?;
        if decoded.len() != 32 {
            decoded.zeroize();
            return None;
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&decoded);
        decoded.zeroize();
        if K256Keypair::from_private_key(&bytes).is_err() {
            bytes.zeroize();
            return None;
        }
        Some(Self(bytes))
    }

    /// The key file's text: 64 hex characters and a line feed, as
    /// [`Self::write_new`] writes it.
    pub fn file_text(&self) -> zeroize::Zeroizing<String> {
        let mut text = hex::encode(self.0);
        text.push('\n');
        zeroize::Zeroizing::new(text)
    }

    /// Whether `other` holds the same key bytes (the two labelers' keys must
    /// differ). Compared in constant time.
    pub fn same_key(&self, other: &Self) -> bool {
        self.0
            .iter()
            .zip(other.0.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }

    fn keypair(&self) -> K256Keypair {
        K256Keypair::from_private_key(&self.0).expect("checked at load")
    }

    /// A fresh key: 32 bytes from the OS random
    /// source, drawn again until they are a valid secp256k1 scalar (non-zero
    /// and below the group order). Every buffer is zeroed.
    pub fn generate() -> Self {
        loop {
            let mut raw = proto_blue::crypto::random_bytes(32);
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&raw);
            raw.zeroize();
            if K256Keypair::from_private_key(&bytes).is_ok() {
                return Self(bytes);
            }
            bytes.zeroize();
        }
    }

    /// Write the key to a new file at `path` as 64 hex characters: created
    /// with `O_CREAT | O_EXCL | O_WRONLY` and mode `0600` (so it never
    /// exists at a looser mode, and an existing file is never overwritten),
    /// set to exactly `0600` whatever the umask, then `fsync`ed. The caller
    /// `fsync`s the directory.
    ///
    /// # Errors
    ///
    /// An I/O error; `AlreadyExists` when `path` exists.
    pub fn write_new(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        let mut text = hex::encode(self.0);
        text.push('\n');
        let written = file.write_all(text.as_bytes());
        text.zeroize();
        written?;
        file.sync_all()
    }
}

/// Read a 32-byte secret from a key file under the module's rules: mode exactly
/// `0600`, owned by the effective UID, 64 hex characters with optional
/// surrounding whitespace. Intermediate buffers are zeroed. (The label key
/// and the UI's OAuth client key share these rules.)
///
/// # Errors
///
/// Any [`KeyFileError`] but `EnvironmentSet` and `InvalidKey`.
pub fn read_secret_file(path: &Path) -> Result<[u8; 32], KeyFileError> {
    use std::os::unix::fs::MetadataExt;
    let io = |e: std::io::Error| KeyFileError::Io {
        path: path.to_owned(),
        kind: e.kind(),
    };
    let meta = std::fs::metadata(path).map_err(io)?;
    check_mode_and_owner(path, meta.mode(), meta.uid(), euid())?;

    let mut raw = std::fs::read(path).map_err(io)?;
    let start = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(raw.len());
    let end = raw
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(0, |i| i + 1);
    let decoded = hex::decode(&raw[start..end.max(start)]);
    raw.zeroize();
    let mut decoded = decoded.map_err(|_| KeyFileError::NotHex {
        path: path.to_owned(),
    })?;
    if decoded.len() != 32 {
        let got = decoded.len();
        decoded.zeroize();
        return Err(KeyFileError::WrongLength {
            path: path.to_owned(),
            got,
        });
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decoded);
    decoded.zeroize();
    Ok(bytes)
}

impl SigningKey {
    /// Sign `msg`: SHA-256, RFC 6979, low-S, as the raw 64-byte `(r, s)`.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let sig = self.keypair().sign(msg).expect("k256 signing cannot fail");
        sig.as_slice()
            .try_into()
            .expect("a compact signature is 64 bytes")
    }

    /// The compressed public key (33 bytes).
    pub fn public_key_compressed(&self) -> Vec<u8> {
        self.keypair().public_key_compressed()
    }

    /// The public key as a multikey (`z…`), the form a DID document's
    /// `#atproto_label` verification method publishes.
    pub fn public_multibase(&self) -> String {
        format_multikey("ES256K", &self.public_key_compressed())
    }

    /// The public key as a `did:key`, for `ozone-metadata.json`.
    pub fn did_key(&self) -> String {
        format_did_key("ES256K", &self.public_key_compressed())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    // A throwaway test key (the signature corpus's, published in
    // tests/fixtures/signature-corpus/KEY.json): it guards nothing.
    const HEX: &str = "b7e3f1c9a2d84ef50712436589bc1d8f023147b68cafed94a8b603c7159d4e2a";
    const DID_KEY: &str = "did:key:zQ3shwPCvpBTKrDwtwYtJfrBD1nCBHbwwp4PRtyhDGA98s3oN";

    fn key_file(contents: &str, mode: u32) -> PathBuf {
        let path = crate::testing::temp_path("label.key");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn no_env(_: &str) -> bool {
        false
    }

    #[test]
    fn a_0600_key_file_loads_and_matches_its_did_key() {
        let path = key_file(&format!("{HEX}\n"), 0o600);
        let key = SigningKey::load_with_env(&path, &no_env).unwrap();
        assert_eq!(key.did_key(), DID_KEY);
        assert_eq!(format!("did:key:{}", key.public_multibase()), DID_KEY);
    }

    #[test]
    fn any_other_mode_is_refused() {
        for mode in [0o644, 0o640, 0o400, 0o700, 0o660, 0o666, 0o604] {
            let path = key_file(HEX, mode);
            let err = SigningKey::load_with_env(&path, &no_env).unwrap_err();
            assert!(
                matches!(err, KeyFileError::Mode { mode: m, .. } if m == mode),
                "{mode:o}: {err}"
            );
        }
    }

    #[test]
    fn a_file_owned_by_another_uid_is_refused() {
        let path = key_file(HEX, 0o600);
        let other = euid().wrapping_add(1);
        match std::os::unix::fs::chown(&path, Some(other), None) {
            Ok(()) => {
                let err = SigningKey::load_with_env(&path, &no_env).unwrap_err();
                assert!(matches!(err, KeyFileError::Owner { .. }), "{err}");
            }
            // Not root: a real foreign-owned file cannot be made; the rule
            // itself is covered below.
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
        }
        let err = check_mode_and_owner(&path, 0o100600, 1000, 1001).unwrap_err();
        assert!(matches!(
            err,
            KeyFileError::Owner {
                owner: 1000,
                euid: 1001,
                ..
            }
        ));
        assert!(check_mode_and_owner(&path, 0o100600, 1000, 1000).is_ok());
    }

    #[test]
    fn the_environment_variable_is_refused_before_the_file_is_read() {
        let missing = crate::testing::temp_path("absent.key");
        let err = SigningKey::load_with_env(&missing, &|n| n == SIGNING_KEY_ENV).unwrap_err();
        assert!(matches!(err, KeyFileError::EnvironmentSet), "{err}");
    }

    #[test]
    fn bad_contents_are_refused() {
        for (contents, want) in [
            ("not hex at all", "hex"),
            ("abcd", "length"),
            (&"00".repeat(32)[..], "invalid"),
        ] {
            let path = key_file(contents, 0o600);
            let err = SigningKey::load_with_env(&path, &no_env).unwrap_err();
            let ok = match want {
                "hex" => matches!(err, KeyFileError::NotHex { .. }),
                "length" => matches!(err, KeyFileError::WrongLength { got: 2, .. }),
                _ => matches!(err, KeyFileError::InvalidKey { .. }),
            };
            assert!(ok, "{contents}: {err}");
        }
        let missing = crate::testing::temp_path("absent.key");
        assert!(matches!(
            SigningKey::load_with_env(&missing, &no_env).unwrap_err(),
            KeyFileError::Io { .. }
        ));
    }

    /// Generation: a fresh key is a valid scalar from the OS
    /// random source, written once (never over an existing file) with mode
    /// exactly 0600, and reads back through the loader as the same key.
    #[test]
    fn a_generated_key_is_written_0600_once_and_reads_back() {
        let a = SigningKey::generate();
        let b = SigningKey::generate();
        assert!(!a.same_key(&b), "two draws differ");
        assert!(K256Keypair::from_private_key(&a.0).is_ok());
        let path = crate::testing::temp_path("generated.key");
        a.write_new(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let loaded = SigningKey::load_with_env(&path, &no_env).unwrap();
        assert!(loaded.same_key(&a));
        assert_eq!(loaded.did_key(), a.did_key());
        // Never overwritten: the second write is refused and the file is
        // still the first key.
        let err = b.write_new(&path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(
            SigningKey::load_with_env(&path, &no_env)
                .unwrap()
                .same_key(&a)
        );
    }

    #[test]
    fn debug_never_prints_the_key() {
        let key = SigningKey::from_bytes([0xAB; 32]);
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "SigningKey(<redacted>)");
        let path = key_file("zz", 0o600);
        let err = SigningKey::load_with_env(&path, &no_env).unwrap_err();
        assert!(!err.to_string().contains("zz"), "{err}");
    }
}
