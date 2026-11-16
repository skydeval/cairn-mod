//! Ozone's env file: the `KEY=VALUE` file its containers start with.
//!
//! One assignment per line; blank lines and lines starting with `#` are
//! skipped; a leading `export ` is allowed; a value wrapped in one pair of
//! single or double quotes loses them. A later assignment of a key wins, as
//! in a shell or compose's `env_file`. Values are never logged.

use std::collections::HashMap;
use std::path::Path;

/// The parsed env file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvFile {
    vars: HashMap<String, String>,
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
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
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
    fn a_line_that_is_not_an_assignment_is_named_by_number() {
        assert_eq!(EnvFile::parse("A=1\nnot an assignment\n"), Err(2));
        assert_eq!(EnvFile::parse("1A=x\n"), Err(1));
        assert_eq!(EnvFile::parse("=x\n"), Err(1));
    }
}
