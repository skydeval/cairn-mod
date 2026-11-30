//! The files a run creates (its key, secret and config files), the marker
//! that lists them, and their removal.
//!
//! - **Creating** ([`create_all`]): first the marker
//!   (`<config-dir>/.cairn-import-files`, mode `0600`, `O_EXCL`, `fsync`ed)
//!   lists every path the run will create, in the format
//!   [`super::marker`] reads. Then each file is created `O_EXCL` at its
//!   mode; right after the create, before anything is written to it, the
//!   run `fstat`s it and appends its `(st_dev, st_ino)` to the marker
//!   (`fsync`ed); then its contents are written and `fsync`ed, and its
//!   directory `fsync`ed. Every created file is held open until the run
//!   ends, so no inode of the run's can be freed and reused meanwhile.
//! - **Removing** ([`Created::remove`], on any failure): every file this
//!   run created, then the marker, each by **the identity rule**: the path
//!   is `lstat`ed and unlinked only when it is a regular file with the
//!   recorded `(st_dev, st_ino)`; anything else at the path is left and
//!   named. A committed run removes only the marker
//!   ([`Created::finish`]).
//! - **A crashed run's marker** ([`act_on_crashed`]), in a run's first step: each listed
//!   file that is still that run's own (its recorded identity, or, for an
//!   entry with none, an empty regular file) is removed, every other listed
//!   path that exists is left and named, then the marker is removed. A dry
//!   run removes nothing and plans as if the removable paths were absent.

use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::marker::{MARKER_NAME, Marker};
use super::refusal::Refusal;

/// The mode of a key or secret file.
pub const SECRET_MODE: u32 = 0o600;
/// The mode of the generated config.
pub const CONFIG_MODE: u32 = 0o640;

/// One file to create.
pub struct Planned {
    /// Its absolute path.
    pub path: PathBuf,
    /// Its mode.
    pub mode: u32,
    /// Its contents (zeroed on drop: most are secrets).
    pub contents: Zeroizing<Vec<u8>>,
}

impl Planned {
    /// A file at `path` with `mode` holding `contents`.
    pub fn new(path: PathBuf, mode: u32, contents: &[u8]) -> Self {
        Self {
            path,
            mode,
            contents: Zeroizing::new(contents.to_vec()),
        }
    }
}

impl std::fmt::Debug for Planned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Planned")
            .field("path", &self.path)
            .field("mode", &format_args!("{:o}", self.mode))
            .finish_non_exhaustive()
    }
}

/// A file this run created, held open.
#[derive(Debug)]
struct Held {
    path: PathBuf,
    id: (u64, u64),
    _file: File,
}

/// Everything the file step created: the marker and the files, in order.
#[derive(Debug, Default)]
pub struct Created {
    marker: Option<Held>,
    files: Vec<Held>,
}

/// The marker line for `value`, ended by a line feed.
fn line(value: &serde_json::Value) -> String {
    let mut s = value.to_string();
    s.push('\n');
    s
}

fn text_of(path: &Path) -> Result<&str, Refusal> {
    path.to_str().ok_or_else(|| {
        Refusal::PathExists(format!(
            "the path {} is not UTF-8, which the files marker cannot record",
            path.display()
        ))
    })
}

fn create_excl(path: &Path, mode: u32) -> std::io::Result<File> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    // Whatever the umask took away.
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    Ok(file)
}

fn sync_dir(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(dir) => File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

/// The identity rule: unlink `path` when it is a regular file with `id`.
/// `Ok(true)` when it was removed or nothing is there; `Ok(false)` when
/// something else is there and was left.
fn remove_if_ours(path: &Path, id: (u64, u64)) -> std::io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_file() || (meta.dev(), meta.ino()) != id {
        return Ok(false);
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

fn io_refusal(path: &Path, what: &str, e: &std::io::Error) -> Refusal {
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        Refusal::PathExists(format!(
            "{} already exists; the import creates its files and never overwrites one",
            path.display()
        ))
    } else {
        Refusal::PathExists(format!("{what} {}: {}", path.display(), e.kind()))
    }
}

/// The file step: the marker in `config_dir`, then each of `plans` in order, as
/// the module docs say.
///
/// # Errors
///
/// `ImportPathExists` naming the path; everything created before it is
/// removed first, and the second value names every path that removal left.
pub fn create_all(
    config_dir: &Path,
    plans: &[Planned],
) -> Result<Created, Box<(Refusal, Vec<String>)>> {
    let mut created = Created::default();
    match create_into(&mut created, config_dir, plans) {
        Ok(()) => Ok(created),
        Err(r) => Err(Box::new((r, created.remove()))),
    }
}

fn create_into(created: &mut Created, config_dir: &Path, plans: &[Planned]) -> Result<(), Refusal> {
    let marker_path = config_dir.join(MARKER_NAME);
    let mut text = String::new();
    for p in plans {
        text.push_str(&line(&serde_json::json!(["path", text_of(&p.path)?])));
    }
    let mut marker = create_excl(&marker_path, SECRET_MODE)
        .map_err(|e| io_refusal(&marker_path, "the files marker", &e))?;
    let meta = marker
        .metadata()
        .map_err(|e| io_refusal(&marker_path, "the files marker", &e))?;
    created.marker = Some(Held {
        path: marker_path.clone(),
        id: (meta.dev(), meta.ino()),
        _file: marker
            .try_clone()
            .map_err(|e| io_refusal(&marker_path, "the files marker", &e))?,
    });
    let marker_io = |e: std::io::Error| io_refusal(&marker_path, "the files marker", &e);
    marker.write_all(text.as_bytes()).map_err(marker_io)?;
    marker.sync_all().map_err(marker_io)?;
    sync_dir(&marker_path).map_err(marker_io)?;
    for p in plans {
        let mut file =
            create_excl(&p.path, p.mode).map_err(|e| io_refusal(&p.path, "creating", &e))?;
        let io = |e: std::io::Error| io_refusal(&p.path, "writing", &e);
        let meta = file.metadata().map_err(io)?;
        let id = (meta.dev(), meta.ino());
        created.files.push(Held {
            path: p.path.clone(),
            id,
            _file: file.try_clone().map_err(io)?,
        });
        let entry = line(&serde_json::json!(["id", text_of(&p.path)?, id.0, id.1]));
        marker.write_all(entry.as_bytes()).map_err(marker_io)?;
        marker.sync_all().map_err(marker_io)?;
        file.write_all(&p.contents).map_err(io)?;
        file.sync_all().map_err(io)?;
        sync_dir(&p.path).map_err(io)?;
    }
    Ok(())
}

impl Created {
    /// The paths created, in order (the marker not included).
    pub fn paths(&self) -> Vec<&Path> {
        self.files.iter().map(|h| h.path.as_path()).collect()
    }

    /// Remove every file this run created, then the marker, by the identity
    /// rule. Returns a line for each path left (another file is there now,
    /// or the removal failed).
    pub fn remove(self) -> Vec<String> {
        let mut left = Vec::new();
        for h in self.files.iter().rev().chain(self.marker.iter()) {
            match remove_if_ours(&h.path, h.id) {
                Ok(true) => tracing::info!(event = "import_file_removed", path = %h.path.display()),
                Ok(false) => {
                    tracing::warn!(event = "import_file_left", path = %h.path.display());
                    left.push(format!(
                        "left {}: another file is there now, not the one this run created",
                        h.path.display()
                    ));
                }
                Err(e) => {
                    tracing::warn!(event = "import_file_left", path = %h.path.display(), error = %e.kind());
                    left.push(format!(
                        "left {}: it could not be removed ({})",
                        h.path.display(),
                        e.kind()
                    ));
                }
            }
        }
        left
    }

    /// A committed import: the files are its own now; remove the marker
    /// only. Returns a line when it was left.
    pub fn finish(mut self) -> Option<String> {
        let marker = self.marker.take()?;
        match remove_if_ours(&marker.path, marker.id) {
            Ok(true) => None,
            Ok(false) => Some(format!(
                "left {}: another file is there now",
                marker.path.display()
            )),
            Err(e) => Some(format!(
                "left {}: it could not be removed ({})",
                marker.path.display(),
                e.kind()
            )),
        }
    }
}

/// What a run's first step did with a crashed run's marker.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recovered {
    /// The listed files that were the crashed run's own: removed (in a dry
    /// run, to be planned as absent).
    pub removed: Vec<PathBuf>,
    /// The listed paths something else is at now: left.
    pub left: Vec<PathBuf>,
}

/// A run's first step: act on a crashed run's marker in `config_dir`, if there is one
/// (module docs). A dry run removes nothing.
///
/// # Errors
///
/// `ImportConfigInvalid`: the marker cannot be read or parsed.
/// `ImportPathExists`: a removal failed.
pub fn act_on_crashed(config_dir: &Path, dry_run: bool) -> Result<Option<Recovered>, Refusal> {
    let Some(marker) = Marker::read(config_dir).map_err(Refusal::ConfigInvalid)? else {
        return Ok(None);
    };
    let mut out = Recovered::default();
    for e in &marker.entries {
        if e.removable() {
            if !dry_run {
                std::fs::remove_file(&e.path)
                    .map_err(|err| io_refusal(&e.path, "removing a crashed run's file", &err))?;
                tracing::warn!(event = "import_crashed_file_removed", path = %e.path.display());
            }
            out.removed.push(e.path.clone());
        } else if std::fs::symlink_metadata(&e.path).is_ok() {
            tracing::warn!(event = "import_crashed_file_left", path = %e.path.display());
            out.left.push(e.path.clone());
        }
    }
    let path = config_dir.join(MARKER_NAME);
    if !dry_run {
        let is_file = std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file());
        if is_file {
            std::fs::remove_file(&path)
                .map_err(|err| io_refusal(&path, "removing a crashed run's marker", &err))?;
        }
        tracing::warn!(
            event = "import_crashed_marker_removed",
            path = %path.display(),
            removed = out.removed.len(),
            left = out.left.len()
        );
    }
    Ok(Some(out))
}

/// Whether something is at `path`, planning as if every path of
/// `absent` were not there (a dry run's crashed files).
pub fn exists(path: &Path, absent: &[PathBuf]) -> bool {
    !absent.iter().any(|a| a == path) && std::fs::symlink_metadata(path).is_ok()
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::fs::MetadataExt as _;

    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::path::absolute(crate::testing::temp_path(name)).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The marker the writer leaves reads back with the reader's format,
    /// each file at its mode with its identity recorded.
    #[test]
    fn the_marker_lists_every_path_then_each_identity() {
        let d = dir("files-marker");
        let plans = [
            Planned::new(d.join("label.key"), SECRET_MODE, b"aa\n"),
            Planned::new(d.join("cairn.toml"), CONFIG_MODE, b"[service]\n"),
        ];
        let created = create_all(&d, &plans).unwrap();
        let marker = Marker::read(&d).unwrap().unwrap();
        assert_eq!(marker.entries.len(), 2);
        for (e, p) in marker.entries.iter().zip(&plans) {
            assert_eq!(e.path, p.path);
            let meta = std::fs::symlink_metadata(&p.path).unwrap();
            assert_eq!(e.id, Some((meta.dev(), meta.ino())));
            assert_eq!(meta.mode() & 0o777, p.mode);
            assert!(e.removable());
        }
        assert_eq!(std::fs::read(d.join("label.key")).unwrap(), b"aa\n");
        let m = std::fs::symlink_metadata(d.join(MARKER_NAME)).unwrap();
        assert_eq!(m.mode() & 0o777, 0o600);
        // A committed run keeps its files and drops the marker.
        assert_eq!(created.finish(), None);
        assert!(!d.join(MARKER_NAME).exists());
        assert!(d.join("cairn.toml").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A failure removes exactly the run's own files; a file put at one of
    /// its paths since is left and named.
    #[test]
    fn removal_takes_only_the_runs_own_files() {
        let d = dir("files-remove");
        let plans = [
            Planned::new(d.join("a.key"), SECRET_MODE, b"a"),
            Planned::new(d.join("b.key"), SECRET_MODE, b"b"),
        ];
        let created = create_all(&d, &plans).unwrap();
        // Another file at b.key: made beside it, then moved over it.
        std::fs::write(d.join("other"), "operator's").unwrap();
        std::fs::rename(d.join("other"), d.join("b.key")).unwrap();
        let left = created.remove();
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].contains("b.key"));
        assert!(!d.join("a.key").exists());
        assert_eq!(std::fs::read(d.join("b.key")).unwrap(), b"operator's");
        assert!(!d.join(MARKER_NAME).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A path that exists refuses the step, and what was made before it
    /// is removed; an existing marker refuses before anything is made.
    #[test]
    fn an_existing_path_refuses_and_removes_what_was_made() {
        let d = dir("files-exists");
        std::fs::write(d.join("b.key"), "mine").unwrap();
        let plans = [
            Planned::new(d.join("a.key"), SECRET_MODE, b"a"),
            Planned::new(d.join("b.key"), SECRET_MODE, b"b"),
        ];
        let (r, left) = *create_all(&d, &plans).unwrap_err();
        assert!(matches!(r, Refusal::PathExists(_)), "{r}");
        assert!(left.is_empty(), "{left:?}");
        assert!(!d.join("a.key").exists());
        assert!(!d.join(MARKER_NAME).exists());
        assert_eq!(std::fs::read(d.join("b.key")).unwrap(), b"mine");
        std::fs::write(d.join(MARKER_NAME), "").unwrap();
        let (r, _) = *create_all(&d, &plans[..1]).unwrap_err();
        assert!(matches!(r, Refusal::PathExists(_)), "{r}");
        assert!(!d.join("a.key").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A run's first step on a crashed run's marker: its own files go, an empty file
    /// with no identity goes, a file the operator put at a listed path
    /// stays; a dry run removes nothing.
    #[test]
    fn a_crashed_runs_files_are_removed_and_the_operators_kept() {
        let d = dir("files-crashed");
        let plans = [
            Planned::new(d.join("label.key"), SECRET_MODE, b"k"),
            Planned::new(d.join("twin.key"), SECRET_MODE, b"t"),
        ];
        let created = create_all(&d, &plans).unwrap();
        // The crash: the run is gone and its handles with it; its marker
        // stays. One more listed path with no identity, empty.
        std::mem::forget(created);
        let p = serde_json::to_string(d.join("cairn.toml").to_str().unwrap()).unwrap();
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(d.join(MARKER_NAME))
            .unwrap();
        f.write_all(format!("[\"path\",{p}]\n").as_bytes()).unwrap();
        std::fs::write(d.join("cairn.toml"), "").unwrap();
        // The operator's real key at twin.key since.
        std::fs::write(d.join("new"), "operator's").unwrap();
        std::fs::rename(d.join("new"), d.join("twin.key")).unwrap();

        let dry = act_on_crashed(&d, true).unwrap().unwrap();
        assert_eq!(dry.removed, [d.join("label.key"), d.join("cairn.toml")]);
        assert_eq!(dry.left, [d.join("twin.key")]);
        assert!(d.join("label.key").exists() && d.join(MARKER_NAME).exists());
        assert!(!exists(&d.join("label.key"), &dry.removed));
        assert!(exists(&d.join("twin.key"), &dry.removed));

        let done = act_on_crashed(&d, false).unwrap().unwrap();
        assert_eq!(done, dry);
        assert!(!d.join("label.key").exists());
        assert!(!d.join("cairn.toml").exists());
        assert_eq!(std::fs::read(d.join("twin.key")).unwrap(), b"operator's");
        assert!(!d.join(MARKER_NAME).exists());
        assert_eq!(act_on_crashed(&d, false).unwrap(), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
