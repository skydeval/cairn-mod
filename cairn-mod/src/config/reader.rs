//! Reading one TOML section with lenient set-aside rules.

use std::ops::RangeInclusive;
use std::path::PathBuf;

use toml::{Table, Value};

use super::{ConfigError, Did, NormalizedUrl, SetAside};

pub(super) fn aside(out: &mut Vec<SetAside>, key: impl Into<String>, problem: impl Into<String>) {
    out.push(SetAside {
        key: key.into(),
        problem: problem.into(),
    });
}

/// One section of the file. Each getter removes its key; [`Section::finish`]
/// sets aside whatever is left as unknown.
pub(super) struct Section {
    name: &'static str,
    table: Table,
}

impl Section {
    /// Take section `name` out of the root table. A section that is not a
    /// table is set aside whole.
    pub(super) fn take(root: &mut Table, name: &'static str, out: &mut Vec<SetAside>) -> Self {
        let table = match root.remove(name) {
            None => Table::new(),
            Some(Value::Table(t)) => t,
            Some(_) => {
                aside(out, name, "expected a table");
                Table::new()
            }
        };
        Self { name, table }
    }

    /// Take the table `key` of this section as a section named `name` (its
    /// full dotted name); `None` when absent. Not a table fails the load.
    pub(super) fn sub(
        &mut self,
        key: &str,
        name: &'static str,
    ) -> Result<Option<Self>, ConfigError> {
        match self.raw(key) {
            None => Ok(None),
            Some(Value::Table(table)) => Ok(Some(Self { name, table })),
            Some(_) => Err(ConfigError::invalid(name, "expected a table")),
        }
    }

    pub(super) fn path(&self, key: &str) -> String {
        format!("{}.{key}", self.name)
    }

    pub(super) fn raw(&mut self, key: &str) -> Option<Value> {
        self.table.remove(key)
    }

    /// A required string.
    pub(super) fn req_str(&mut self, key: &str) -> Result<String, ConfigError> {
        match self.raw(key) {
            None => Err(ConfigError::Missing(self.path(key))),
            Some(Value::String(s)) if !s.is_empty() => Ok(s),
            Some(Value::String(_)) => Err(ConfigError::invalid(self.path(key), "empty")),
            Some(_) => Err(ConfigError::invalid(self.path(key), "expected a string")),
        }
    }

    /// A required DID.
    pub(super) fn req_did(&mut self, key: &str) -> Result<Did, ConfigError> {
        let s = self.req_str(key)?;
        Did::parse(&s).ok_or_else(|| ConfigError::invalid(self.path(key), "not a DID"))
    }

    /// A required https URL.
    pub(super) fn req_https(&mut self, key: &str) -> Result<NormalizedUrl, ConfigError> {
        let s = self.req_str(key)?;
        NormalizedUrl::https(&s).map_err(|e| ConfigError::invalid(self.path(key), e))
    }

    /// An optional key that may not be set aside: absent is `None`, a bad
    /// value fails the load.
    pub(super) fn strict_opt<T>(
        &mut self,
        key: &str,
        parse: impl Fn(&str) -> Result<T, String>,
    ) -> Result<Option<T>, ConfigError> {
        match self.raw(key) {
            None => Ok(None),
            Some(Value::String(s)) => parse(&s)
                .map(Some)
                .map_err(|e| ConfigError::invalid(self.path(key), e)),
            Some(_) => Err(ConfigError::invalid(self.path(key), "expected a string")),
        }
    }

    /// An optional boolean that may not be set aside: absent is `None`,
    /// anything but `true` or `false` fails the load.
    pub(super) fn strict_bool(&mut self, key: &str) -> Result<Option<bool>, ConfigError> {
        match self.raw(key) {
            None => Ok(None),
            Some(Value::Boolean(b)) => Ok(Some(b)),
            Some(_) => Err(ConfigError::invalid(
                self.path(key),
                "expected true or false",
            )),
        }
    }

    /// An optional integer that may not be set aside: absent is `None`; a
    /// value outside `range`, or not an integer, fails the load.
    pub(super) fn strict_int(
        &mut self,
        key: &str,
        range: RangeInclusive<i64>,
    ) -> Result<Option<i64>, ConfigError> {
        match self.raw(key) {
            None => Ok(None),
            Some(Value::Integer(n)) if range.contains(&n) => Ok(Some(n)),
            Some(Value::Integer(n)) => Err(ConfigError::invalid(
                self.path(key),
                format!("{n} is outside {}..={}", range.start(), range.end()),
            )),
            Some(_) => Err(ConfigError::invalid(self.path(key), "expected an integer")),
        }
    }

    /// An optional integer in `range`; anything else is set aside for
    /// `default`.
    pub(super) fn opt_int(
        &mut self,
        key: &str,
        range: RangeInclusive<i64>,
        default: i64,
        out: &mut Vec<SetAside>,
    ) -> i64 {
        match self.raw(key) {
            None => default,
            Some(Value::Integer(n)) if range.contains(&n) => n,
            Some(Value::Integer(n)) => {
                aside(
                    out,
                    self.path(key),
                    format!(
                        "{n} is outside {}..={}; default {default} applies",
                        range.start(),
                        range.end()
                    ),
                );
                default
            }
            Some(_) => {
                aside(out, self.path(key), "expected an integer");
                default
            }
        }
    }

    /// An optional string passed through `parse`; a bad value is set aside.
    pub(super) fn opt_string_with<T>(
        &mut self,
        key: &str,
        out: &mut Vec<SetAside>,
        parse: impl Fn(&str) -> Result<T, String>,
    ) -> Option<T> {
        match self.raw(key) {
            None => None,
            Some(Value::String(s)) => match parse(&s) {
                Ok(v) => Some(v),
                Err(e) => {
                    aside(out, self.path(key), e);
                    None
                }
            },
            Some(_) => {
                aside(out, self.path(key), "expected a string");
                None
            }
        }
    }

    /// An optional file path.
    pub(super) fn opt_path(&mut self, key: &str, out: &mut Vec<SetAside>) -> Option<PathBuf> {
        self.opt_string_with(key, out, |s| {
            if s.is_empty() {
                Err("empty".to_owned())
            } else {
                Ok(PathBuf::from(s))
            }
        })
    }

    /// An optional list; each bad entry is set aside on its own. `None` when
    /// absent or not a list.
    pub(super) fn opt_list<T>(
        &mut self,
        key: &str,
        out: &mut Vec<SetAside>,
        parse: impl Fn(&Value) -> Result<T, String>,
    ) -> Option<Vec<T>> {
        match self.raw(key) {
            None => None,
            Some(Value::Array(items)) => Some(
                items
                    .iter()
                    .enumerate()
                    .filter_map(|(i, item)| match parse(item) {
                        Ok(v) => Some(v),
                        Err(e) => {
                            aside(out, format!("{}[{i}]", self.path(key)), e);
                            None
                        }
                    })
                    .collect(),
            ),
            Some(_) => {
                aside(out, self.path(key), "expected a list");
                None
            }
        }
    }

    /// Set aside every key no getter took.
    pub(super) fn finish(self, out: &mut Vec<SetAside>) {
        for key in self.table.keys() {
            aside(out, format!("{}.{key}", self.name), "unknown key");
        }
    }
}
