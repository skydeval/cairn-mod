//! The CDN senders' secrets, each in a file under the key-file rules (mode
//! exactly 0600, owned by the effective user, never from the environment):
//! Bunny's access key and the video service's key, read once at start, and
//! the AWS shared-credentials file, read again whenever its modification
//! time changes, so a rotated key needs no restart. No value is ever
//! logged, shown or printed by `Debug`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use zeroize::Zeroizing;

/// Why a secret file was refused (`cairn serve` exits 78, naming the key).
#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    /// The file or its metadata could not be read.
    #[error("{key} {path} cannot be read: {kind}")]
    Io {
        /// The configuration key naming the file.
        key: &'static str,
        /// The path.
        path: String,
        /// The I/O error kind.
        kind: std::io::ErrorKind,
    },
    /// The mode or the owner breaks the key-file rules.
    #[error("{key} {path} must have mode 600 and be owned by this process's user")]
    Mode {
        /// The configuration key.
        key: &'static str,
        /// The path.
        path: String,
    },
    /// Nothing usable in it.
    #[error("{key} {path}: {problem}")]
    Content {
        /// The configuration key.
        key: &'static str,
        /// The path.
        path: String,
        /// What is wrong (never a value from the file).
        problem: &'static str,
    },
}

/// The file's text, checked under the key-file rules, and its modification
/// time.
fn read_checked(
    key: &'static str,
    path: &Path,
) -> Result<(Zeroizing<String>, Option<SystemTime>), SecretError> {
    use std::os::unix::fs::MetadataExt;
    let shown = path.display().to_string();
    let io = |e: std::io::Error| SecretError::Io {
        key,
        path: shown.clone(),
        kind: e.kind(),
    };
    let meta = std::fs::metadata(path).map_err(io)?;
    if crate::auth::key::check_mode_and_owner(
        path,
        meta.mode(),
        meta.uid(),
        crate::auth::key::euid(),
    )
    .is_err()
    {
        return Err(SecretError::Mode { key, path: shown });
    }
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(io)?);
    Ok((text, meta.modified().ok()))
}

/// A one-value key file (`[cdn.bunny] access_key_file`, `[cdn.video]
/// key_file`): its first line, surrounding whitespace removed.
///
/// # Errors
///
/// [`SecretError`].
pub fn read_key_file(key: &'static str, path: &Path) -> Result<Zeroizing<String>, SecretError> {
    let (text, _) = read_checked(key, path)?;
    let line = text.lines().next().unwrap_or_default().trim();
    if line.is_empty() {
        return Err(SecretError::Content {
            key,
            path: path.display().to_string(),
            problem: "the file is empty",
        });
    }
    Ok(Zeroizing::new(line.to_owned()))
}

/// One profile of an AWS shared-credentials file.
#[derive(Clone)]
pub struct AwsCredentials {
    /// `aws_access_key_id`.
    pub access_key_id: String,
    /// `aws_secret_access_key`.
    pub secret_access_key: Zeroizing<String>,
    /// `aws_session_token`, when set.
    pub session_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsCredentials").finish_non_exhaustive()
    }
}

/// The key the credentials file is named by.
pub const CREDENTIALS_KEY: &str = "[cdn.cloudfront] credentials_file";

/// Profile `profile` of the shared-credentials text `text`: `[name]` (or
/// `[profile name]`) sections of `key = value` lines, `#` and `;` comments.
///
/// # Errors
///
/// What is missing, naming no value.
pub fn parse_credentials(text: &str, profile: &str) -> Result<AwsCredentials, &'static str> {
    let mut in_profile = false;
    let mut found = false;
    let (mut id, mut secret, mut token) = (None, None, None);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let name = name.trim();
            let name = name.strip_prefix("profile ").map_or(name, str::trim);
            in_profile = name == profile;
            found |= in_profile;
            continue;
        }
        if !in_profile {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "aws_access_key_id" => id = Some(v.to_owned()),
            "aws_secret_access_key" => secret = Some(Zeroizing::new(v.to_owned())),
            "aws_session_token" if !v.is_empty() => token = Some(Zeroizing::new(v.to_owned())),
            _ => {}
        }
    }
    if !found {
        return Err("the profile is not in the file");
    }
    let access_key_id = id
        .filter(|i| !i.is_empty())
        .ok_or("the profile has no aws_access_key_id")?;
    let secret_access_key = secret
        .filter(|s| !s.is_empty())
        .ok_or("the profile has no aws_secret_access_key")?;
    Ok(AwsCredentials {
        access_key_id,
        secret_access_key,
        session_token: token,
    })
}

/// The CloudFront credentials file, re-read when its modification time
/// changes. A re-read that fails keeps the credentials in hand (logged
/// `cdn_credentials_reload_failed`, naming no value).
pub struct CredentialsFile {
    path: PathBuf,
    profile: String,
    cached: Mutex<(Option<SystemTime>, Arc<AwsCredentials>)>,
}

impl std::fmt::Debug for CredentialsFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialsFile")
            .field("path", &self.path)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

fn load(path: &Path, profile: &str) -> Result<(Option<SystemTime>, AwsCredentials), SecretError> {
    let (text, mtime) = read_checked(CREDENTIALS_KEY, path)?;
    let creds = parse_credentials(&text, profile).map_err(|problem| SecretError::Content {
        key: CREDENTIALS_KEY,
        path: path.display().to_string(),
        problem,
    })?;
    Ok((mtime, creds))
}

impl CredentialsFile {
    /// Read `path`'s `profile` now.
    ///
    /// # Errors
    ///
    /// [`SecretError`].
    pub fn open(path: &Path, profile: &str) -> Result<Self, SecretError> {
        let (mtime, creds) = load(path, profile)?;
        Ok(Self {
            path: path.to_owned(),
            profile: profile.to_owned(),
            cached: Mutex::new((mtime, Arc::new(creds))),
        })
    }

    /// The credentials, re-read first when the file's modification time
    /// changed.
    pub fn current(&self) -> Arc<AwsCredentials> {
        let now = std::fs::metadata(&self.path)
            .ok()
            .and_then(|m| m.modified().ok());
        let mut cached = self.cached.lock().unwrap_or_else(PoisonError::into_inner);
        if now.is_some() && now != cached.0 {
            match load(&self.path, &self.profile) {
                Ok((mtime, creds)) => {
                    *cached = (mtime, Arc::new(creds));
                    tracing::info!(event = "cdn_credentials_reloaded");
                }
                Err(e) => {
                    // Not again until the file changes once more.
                    cached.0 = now;
                    tracing::warn!(event = "cdn_credentials_reload_failed", error = %e);
                }
            }
        }
        cached.1.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_is_read_from_the_shared_credentials_format() {
        let text = "# comment\n[default]\naws_access_key_id = AKID1\naws_secret_access_key=s1\n\n\
                    [profile cdn]\naws_access_key_id = AKID2\naws_secret_access_key = s2\n\
                    aws_session_token = t2\n";
        let d = parse_credentials(text, "default").unwrap();
        assert_eq!(
            (d.access_key_id.as_str(), d.secret_access_key.as_str()),
            ("AKID1", "s1")
        );
        assert!(d.session_token.is_none());
        let c = parse_credentials(text, "cdn").unwrap();
        assert_eq!(c.session_token.as_deref().map(String::as_str), Some("t2"));
        assert!(parse_credentials(text, "other").is_err());
        assert!(parse_credentials("[default]\naws_access_key_id = A\n", "default").is_err());
        assert!(!format!("{c:?}").contains("s2"), "no secret in Debug");
    }

    /// The key-file rules, and a rotated file read again with no restart.
    #[test]
    fn the_files_follow_the_key_file_rules_and_a_rotation_is_picked_up() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::testing::key_dir();
        let key = dir.join("bunny.key");
        std::fs::write(&key, "the-key\n").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            read_key_file("[cdn.bunny] access_key_file", &key),
            Err(SecretError::Mode { .. })
        ));
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_key_file("[cdn.bunny] access_key_file", &key)
                .unwrap()
                .as_str(),
            "the-key"
        );
        let creds = dir.join("aws");
        let write = |id: &str| {
            std::fs::write(
                &creds,
                format!("[default]\naws_access_key_id = {id}\naws_secret_access_key = s\n"),
            )
            .unwrap();
            std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        write("AKID1");
        let f = CredentialsFile::open(&creds, "default").unwrap();
        assert_eq!(f.current().access_key_id, "AKID1");
        // A later modification time: read again.
        write("AKID2");
        let later = SystemTime::now() + std::time::Duration::from_secs(5);
        std::fs::File::options()
            .write(true)
            .open(&creds)
            .unwrap()
            .set_modified(later)
            .unwrap();
        assert_eq!(f.current().access_key_id, "AKID2");
    }
}
