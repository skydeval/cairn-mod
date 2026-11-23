//! The import report's items: one entry each about something the run did
//! not carry as it was, or did in a way the operator should know about.
//! An item never holds a secret.

/// One item.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// Its reason, a fixed name (`env_unknown`, `did_document_built`, …).
    pub reason: &'static str,
    /// What it is about.
    pub detail: serde_json::Value,
}

impl Item {
    /// An item.
    pub fn new(reason: &'static str, detail: serde_json::Value) -> Self {
        Self { reason, detail }
    }
}

impl std::fmt::Display for Item {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason, self.detail)
    }
}
