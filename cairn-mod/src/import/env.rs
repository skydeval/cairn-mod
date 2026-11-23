//! Ozone's env file: the `KEY=VALUE` file its containers start with.
//!
//! One assignment per line; blank lines and lines starting with `#` are
//! skipped; a leading `export ` is allowed; a value wrapped in one pair of
//! single or double quotes loses them. A later assignment of a key wins, as
//! in a shell or compose's `env_file`. Values are never logged.

use std::collections::HashMap;
use std::path::Path;

/// The parsed env file. Its `Debug` names the variables, never a value.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EnvFile {
    vars: HashMap<String, String>,
}

impl std::fmt::Debug for EnvFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvFile")
            .field("names", &self.names())
            .finish_non_exhaustive()
    }
}

impl EnvFile {
    /// Read and parse the file at `path`.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or a line is neither blank, a comment nor
    /// an assignment (named by its line number, never its text).
    pub fn read(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read the env file {}: {}", path.display(), e.kind()))?;
        Self::parse(&text).map_err(|line| {
            format!(
                "the env file {} has a line that is not KEY=VALUE (line {line})",
                path.display()
            )
        })
    }

    /// Parse env file text.
    ///
    /// # Errors
    ///
    /// The number of the first line that is not an assignment.
    pub fn parse(text: &str) -> Result<Self, usize> {
        let mut vars = HashMap::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line = line.strip_prefix("export ").unwrap_or(line);
            let (key, value) = line.split_once('=').ok_or(i + 1)?;
            let key = key.trim();
            let valid = !key.is_empty()
                && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !key.as_bytes()[0].is_ascii_digit();
            if !valid {
                return Err(i + 1);
            }
            let value = value.trim();
            let value = [b'"', b'\'']
                .iter()
                .find_map(|q| {
                    let b = value.as_bytes();
                    (b.len() >= 2 && b[0] == *q && b[b.len() - 1] == *q)
                        .then(|| &value[1..value.len() - 1])
                })
                .unwrap_or(value);
            vars.insert(key.to_owned(), value.to_owned());
        }
        Ok(Self { vars })
    }

    /// A variable's value; an empty one reads as unset.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.vars
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Every variable the file sets (empty ones included), sorted.
    pub fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.vars.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    /// A file of these variables (tests and the command's own values).
    pub fn from_pairs<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        Self {
            vars: pairs
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        }
    }

    /// The file with every `--rebase` applied to every value but
    /// [`NOT_REBASED`]'s, in the order given.
    pub fn rebased(&self, rebases: &[Rebase]) -> Self {
        let vars = self
            .vars
            .iter()
            .map(|(k, v)| {
                let v = if NOT_REBASED.contains(&k.as_str()) {
                    v.clone()
                } else {
                    rebases.iter().fold(v.clone(), |acc, r| r.apply(&acc))
                };
                (k.clone(), v)
            })
            .collect();
        Self { vars }
    }
}

/// The variables `--rebase` never rewrites: their values may be
/// credentials, carried as given.
pub const NOT_REBASED: [&str; 1] = ["OZONE_PDS_HEADERS"];

/// One `--rebase <from>=<to>`: a URL prefix (`from` holds `://`), or a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rebase {
    /// Every value (or comma-separated item) starting with `from` has that
    /// prefix replaced by `to`.
    Prefix {
        /// The prefix replaced.
        from: String,
        /// Its replacement.
        to: String,
    },
    /// Every URL (or comma-separated URL item) whose host is `from` has its
    /// host and port replaced by `to`.
    Host {
        /// The host replaced (compared without case).
        from: String,
        /// Its replacement, a host with an optional port.
        to: String,
    },
}

impl Rebase {
    /// Parse `<from>=<to>`.
    ///
    /// # Errors
    ///
    /// No `=`, or an empty side.
    pub fn parse(arg: &str) -> Result<Self, String> {
        let (from, to) = arg
            .split_once('=')
            .filter(|(f, t)| !f.is_empty() && !t.is_empty())
            .ok_or_else(|| format!("--rebase {arg:?} is not <from>=<to>"))?;
        if from.contains("://") {
            Ok(Self::Prefix {
                from: from.to_owned(),
                to: to.to_owned(),
            })
        } else if from.contains(['/', '@', ':']) {
            Err(format!(
                "--rebase {arg:?}: <from> is a host, or a URL prefix with its scheme"
            ))
        } else {
            Ok(Self::Host {
                from: from.to_ascii_lowercase(),
                to: to.to_owned(),
            })
        }
    }

    /// `value` with this rebase applied, item by comma-separated item.
    pub fn apply(&self, value: &str) -> String {
        value
            .split(',')
            .map(|item| self.apply_one(item))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn apply_one(&self, item: &str) -> String {
        match self {
            Self::Prefix { from, to } => match item.strip_prefix(from.as_str()) {
                Some(rest) => format!("{to}{rest}"),
                None => item.to_owned(),
            },
            Self::Host { from, to } => {
                let Some(start) = item.find("://").map(|i| i + 3) else {
                    return item.to_owned();
                };
                let rest = &item[start..];
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                let authority = &rest[..end];
                // Credentials stay; the host and port after them change.
                let at = authority.rfind('@').map_or(0, |i| i + 1);
                let host_port = &authority[at..];
                let host = if host_port.starts_with('[') {
                    host_port.find(']').map_or(host_port, |i| &host_port[..=i])
                } else {
                    host_port.split(':').next().unwrap_or(host_port)
                };
                if !host.eq_ignore_ascii_case(from) {
                    return item.to_owned();
                }
                format!(
                    "{}{}{}{}",
                    &item[..start],
                    &authority[..at],
                    to,
                    &rest[end..]
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignments_comments_quotes_and_export() {
        let env = EnvFile::parse(
            "# Ozone\n\nOZONE_DB_POSTGRES_URL=postgres://o:p@pg:5432/ozone\n\
             export OZONE_DB_POSTGRES_SCHEMA=\"ozone\"\nOZONE_PUBLIC_URL='https://mod.example'\n\
             OZONE_EMPTY=\nOZONE_DB_POSTGRES_SCHEMA=later\n",
        )
        .unwrap();
        assert_eq!(
            env.get("OZONE_DB_POSTGRES_URL"),
            Some("postgres://o:p@pg:5432/ozone")
        );
        assert_eq!(env.get("OZONE_DB_POSTGRES_SCHEMA"), Some("later"));
        assert_eq!(env.get("OZONE_PUBLIC_URL"), Some("https://mod.example"));
        assert_eq!(env.get("OZONE_EMPTY"), None);
        assert_eq!(env.get("MISSING"), None);
    }

    #[test]
    fn rebases_rewrite_hosts_and_prefixes_but_never_the_headers() {
        let env = EnvFile::parse(
            "OZONE_DB_POSTGRES_URL=postgresql://ozone:pw@postgres:5432/ozone\n\
             OZONE_PDS_URL=http://pds:3000\nOZONE_CDN_PATHS=/a/%s,/b/%s\n\
             OZONE_CHAT_URL=http://chat:3000/x\nOZONE_PDS_HEADERS=x-host:http://pds:3000\n\
             OZONE_APPVIEW_URL=https://Postgres.example/\n",
        )
        .unwrap();
        let rebases = [
            Rebase::parse("postgres=127.0.0.1:5432").unwrap(),
            Rebase::parse("http://pds:3000=https://pds.example.com").unwrap(),
            Rebase::parse("chat=chat.example.com").unwrap(),
        ];
        let r = env.rebased(&rebases);
        assert_eq!(
            r.get("OZONE_DB_POSTGRES_URL"),
            Some("postgresql://ozone:pw@127.0.0.1:5432/ozone")
        );
        assert_eq!(r.get("OZONE_PDS_URL"), Some("https://pds.example.com"));
        assert_eq!(
            r.get("OZONE_CHAT_URL"),
            Some("http://chat.example.com/x"),
            "a host rebase keeps the scheme; the https check comes after"
        );
        assert_eq!(r.get("OZONE_CDN_PATHS"), Some("/a/%s,/b/%s"));
        assert_eq!(
            r.get("OZONE_PDS_HEADERS"),
            Some("x-host:http://pds:3000"),
            "the headers are carried as given"
        );
        assert_eq!(
            r.get("OZONE_APPVIEW_URL"),
            Some("https://Postgres.example/"),
            "only a whole host matches"
        );
        for bad in ["noequals", "=x", "x=", "a/b=c", "user@h=c"] {
            assert!(Rebase::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_line_that_is_not_an_assignment_is_named_by_number() {
        assert_eq!(EnvFile::parse("A=1\nnot an assignment\n"), Err(2));
        assert_eq!(EnvFile::parse("1A=x\n"), Err(1));
        assert_eq!(EnvFile::parse("=x\n"), Err(1));
    }
}
