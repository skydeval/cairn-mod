//! The chat gate: whether message and conversation subjects may be
//! written.

#![deny(clippy::wildcard_enum_match_arm)]

use std::sync::Arc;

use sqlx::PgPool;

use crate::error::XrpcError;

/// Whether message and conversation subjects may be written: closed until
/// the contract step has dropped the status uniquenesses a conversation
/// status beside its account's would break
/// ([`crate::db::contract::chat_gate_open`]). `cairn serve` reads the
/// catalog at start and, while closed, once a minute; once open it stays
/// open. Clones share one gate.
#[derive(Debug, Clone, Default)]
pub struct ChatGate(Arc<std::sync::atomic::AtomicBool>);

impl ChatGate {
    /// A gate already open.
    pub fn open() -> Self {
        Self(Arc::new(std::sync::atomic::AtomicBool::new(true)))
    }

    /// A closed gate.
    pub fn closed() -> Self {
        Self::default()
    }

    /// Whether it is open.
    pub fn is_open(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Read the catalog's predicate once, opening the gate when it holds.
    /// Returns whether the gate is open.
    ///
    /// # Errors
    ///
    /// A database error; the gate is left as it was.
    pub async fn read(&self, pool: &PgPool) -> Result<bool, sqlx::Error> {
        if self.is_open() {
            return Ok(true);
        }
        let open = crate::db::contract::chat_gate_open(pool).await?;
        if open {
            self.0.store(true, std::sync::atomic::Ordering::Release);
            tracing::info!(event = "chat_gate_opened");
        }
        Ok(open)
    }

    /// `503 ContractPending` for a message or conversation subject while
    /// the gate is closed.
    ///
    /// # Errors
    ///
    /// That refusal.
    pub fn check(&self, subject: &crate::model::subject::Subject) -> Result<(), XrpcError> {
        use crate::model::subject::SubjectKind;
        let chat = match subject.kind() {
            SubjectKind::Message { .. } | SubjectKind::Convo { .. } => true,
            SubjectKind::Account | SubjectKind::Record(_) | SubjectKind::Hidden(_) => false,
        };
        if chat && !self.is_open() {
            return Err(XrpcError::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "ContractPending",
                Some(
                    "chat subjects are unavailable until the operator runs `cairn migrate --contract`",
                ),
            ));
        }
        Ok(())
    }
}
