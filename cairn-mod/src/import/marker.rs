//! The files marker: `<config-dir>/.cairn-import-files`, which a run that
//! creates files writes before it creates any of them, so that a crashed
//! run's files can be told from the operator's.
//!
//! **Format.** One JSON array per line, appended in order and each line
//! ended by a line feed:
//!
//! - `["path", "<absolute path>"]`: a path the run will create, listed
//!   before any file is written;
//! - `["id", "<absolute path>", <st_dev>, <st_ino>]`: the identity of the
//!   file just created at that path, appended right after its `O_EXCL`
//!   create and before anything is written to it.
//!
//! A last line with no line feed is a write the crash cut short, and is
//! ignored.
//!
//! **The identity rule** ([`Entry::removable`]): a listed path is a crashed
//! run's file only while it is a regular file (not a link) with the
//! recorded identity; an entry with no identity (the crash fell between the
//! create and the entry) only while it is an empty regular file, since a
//! file's contents are written only after its entry. Anything else at the
//! path is the operator's and is left.
//!
//! This module reads the marker. The run decides, before any connection,
//! which database URL a listed `--config` stands for (the default
//! variable, since the crashed run generated that file and the run removes
//! it); removing the files is the run's file step.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The marker's file name, in the config directory.
pub const MARKER_NAME: &str = ".cairn-import-files";

/// One listed path, with the identity of the file created there, if the
/// crashed run recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The path.
    pub path: PathBuf,
    /// `(st_dev, st_ino)` of the file created at it.
    pub id: Option<(u64, u64)>,
}

impl Entry {
    /// Whether the file at the path is the crashed run's, by the identity
    /// rule above. A path with nothing at it is not removable (there is
    /// nothing to remove).
    pub fn removable(&self) -> bool {
        let Ok(meta) = std::fs::symlink_metadata(&self.path) else {
            return false;
        };
        if !meta.file_type().is_file() {
            return false;
        }
        match self.id {
            Some((dev, ino)) => meta.dev() == dev && meta.ino() == ino,
            None => meta.len() == 0,
        }
    }
}

/// A crashed run's marker, read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Marker {
    /// Every listed path, in the order listed.
    pub entries: Vec<Entry>,
}

impl Marker {
    /// The marker in `config_dir`, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// It exists but cannot be read, or a line is not one of the two forms
    /// (named by its number, never its text).
    pub fn read(config_dir: &Path) -> Result<Option<Self>, String> {
        let path = config_dir.join(MARKER_NAME);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "a crashed import's files marker {} cannot be read: {}",
                    path.display(),
                    e.kind()
                ));
            }
        };
        Self::parse(&text).map(Some).map_err(|line| {
            format!(
                "a crashed import's files marker {} has a line that is not an entry (line {line})",
                path.display()
            )
        })
    }

    /// Parse marker text.
    ///
    /// # Errors
    ///
    /// The number of the first line that is not an entry.
    pub fn parse(text: &str) -> Result<Self, usize> {
        let mut entries: Vec<Entry> = Vec::new();
        // Every complete line: a last line without its line feed is cut
        // short and left out.
        let complete = match text.rfind('\n') {
            Some(end) => &text[..end],
            None => "",
        };
        if complete.is_empty() {
            return Ok(Self { entries });
        }
        for (i, line) in complete.split('\n').enumerate() {
            let n = i + 1;
            let v: Vec<serde_json::Value> = serde_json::from_str(line).map_err(|_| n)?;
            match v.as_slice() {
                [
                    serde_json::Value::String(kind),
                    serde_json::Value::String(p),
                ] if kind == "path" => {
                    let path = PathBuf::from(p);
                    if !path.is_absolute() {
                        return Err(n);
                    }
                    if !entries.iter().any(|e| e.path == path) {
                        entries.push(Entry { path, id: None });
                    }
                }
                [
                    serde_json::Value::String(kind),
                    serde_json::Value::String(p),
                    dev,
                    ino,
                ] if kind == "id" => {
                    let (Some(dev), Some(ino)) = (dev.as_u64(), ino.as_u64()) else {
                        return Err(n);
                    };
                    let path = PathBuf::from(p);
                    let entry = entries.iter_mut().find(|e| e.path == path).ok_or(n)?;
                    entry.id = Some((dev, ino));
                }
                _ => return Err(n),
            }
        }
        Ok(Self { entries })
    }

    /// The entry for `path`, if listed.
    pub fn entry(&self, path: &Path) -> Option<&Entry> {
        self.entries.iter().find(|e| e.path == path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_identities_and_a_cut_last_line() {
        let m = Marker::parse(
            "[\"path\",\"/etc/cairn/cairn.toml\"]\n[\"path\",\"/etc/cairn/oauth.key\"]\n\
             [\"id\",\"/etc/cairn/oauth.key\",64769,1234]\n[\"id\",\"/etc/cairn/cai",
        )
        .unwrap();
        assert_eq!(
            m.entries,
            [
                Entry {
                    path: "/etc/cairn/cairn.toml".into(),
                    id: None
                },
                Entry {
                    path: "/etc/cairn/oauth.key".into(),
                    id: Some((64769, 1234))
                },
            ]
        );
        assert_eq!(Marker::parse("").unwrap(), Marker::default());
        assert_eq!(
            Marker::parse("[\"path\",\"/a\"]").unwrap(),
            Marker::default()
        );
    }

    #[test]
    fn a_line_that_is_not_an_entry_is_named_by_number() {
        assert_eq!(Marker::parse("[\"path\",\"/a\"]\nnot json\n"), Err(2));
        assert_eq!(Marker::parse("[\"path\",\"relative\"]\n"), Err(1));
        assert_eq!(
            Marker::parse("[\"id\",\"/a\",1,2]\n"),
            Err(1),
            "an id before its path"
        );
        assert_eq!(
            Marker::parse("[\"path\",\"/a\"]\n[\"id\",\"/a\",-1,2]\n"),
            Err(2)
        );
        assert_eq!(Marker::parse("[\"other\",\"/a\"]\n"), Err(1));
    }

    #[test]
    fn only_the_crashed_runs_own_file_is_removable() {
        let dir = crate::testing::temp_path("marker-dir");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("cairn.toml");
        std::fs::write(&file, "x").unwrap();
        let meta = std::fs::symlink_metadata(&file).unwrap();
        let own = Entry {
            path: file.clone(),
            id: Some((meta.dev(), meta.ino())),
        };
        assert!(own.removable());
        let other = Entry {
            path: file.clone(),
            id: Some((meta.dev(), meta.ino() + 1)),
        };
        assert!(!other.removable(), "another inode is the operator's");
        let no_id = Entry {
            path: file.clone(),
            id: None,
        };
        assert!(!no_id.removable(), "a file with contents and no identity");
        std::fs::write(&file, "").unwrap();
        assert!(no_id.removable(), "an empty file with no identity");
        let link = dir.join("link.toml");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let lmeta = std::fs::metadata(&link).unwrap();
        let via_link = Entry {
            path: link.clone(),
            id: Some((lmeta.dev(), lmeta.ino())),
        };
        assert!(!via_link.removable(), "a link is never removed");
        let gone = Entry {
            path: dir.join("absent"),
            id: None,
        };
        assert!(!gone.removable());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
