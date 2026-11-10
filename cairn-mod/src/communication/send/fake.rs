//! A scripted [`Mailer`] for the event path's and the UI's tests: records
//! each send, answers from a queue (delivered when empty), optionally holds
//! each send for a while and runs a hook when a send starts.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{EmailRequest, Mailer, Outcome, Sent};

/// One recorded send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentMail {
    /// The recipient DID.
    pub did: String,
    /// The subject line.
    pub subject: String,
    /// The content.
    pub content: String,
    /// The slot wait the caller asked for.
    pub wait: Duration,
}

/// A hook run when a send starts (e.g. an E1 fake flipping a member out).
pub type OnSend = Arc<dyn Fn() + Send + Sync>;

/// The fake.
#[derive(Default)]
pub struct FakeMailer {
    /// Every send, in order.
    pub sent: Mutex<Vec<SentMail>>,
    /// Outcomes to answer, in order; [`Outcome::Delivered`] when empty.
    pub outcomes: Mutex<VecDeque<Outcome>>,
    /// How long each send takes.
    pub hold: Mutex<Duration>,
    /// Run when a send starts.
    pub on_send: Mutex<Option<OnSend>>,
}

impl fmt::Debug for FakeMailer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeMailer").finish_non_exhaustive()
    }
}

impl FakeMailer {
    /// The sends so far.
    pub fn sends(&self) -> Vec<SentMail> {
        self.sent.lock().unwrap().clone()
    }

    /// Answer the next send with `o`.
    pub fn answer(&self, o: Outcome) {
        self.outcomes.lock().unwrap().push_back(o);
    }

    /// Hold each send for `d`.
    pub fn hold_for(&self, d: Duration) {
        *self.hold.lock().unwrap() = d;
    }
}

impl Mailer for FakeMailer {
    fn send<'a>(
        &'a self,
        req: EmailRequest<'a>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Sent> + Send + 'a>> {
        Box::pin(async move {
            self.sent.lock().unwrap().push(SentMail {
                did: req.recipient_did.to_owned(),
                subject: req.subject.to_owned(),
                content: req.content.to_owned(),
                wait: req.wait,
            });
            let hook = self.on_send.lock().unwrap().clone();
            if let Some(h) = hook {
                h();
            }
            let hold = *self.hold.lock().unwrap();
            if !hold.is_zero() {
                tokio::time::sleep(hold).await;
            }
            let outcome = self
                .outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Outcome::Delivered);
            Sent {
                outcome,
                host: Some("pds.example".to_owned()),
            }
        })
    }
}
