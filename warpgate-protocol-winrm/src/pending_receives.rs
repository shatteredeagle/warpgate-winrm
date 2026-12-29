//! The `Receive` long polls a session has waiting on the target, by shell.
//!
//! A real WinRM server ends the pending `Receive` requests of a shell when the shell is
//! disconnected. Windows PowerShell 5.1 relies on it: `Disconnect-PSSession` keeps the session
//! in `Disconnecting` until its own outstanding `Receive` has come back, however the
//! `Disconnect` itself was answered. A `Disconnect` that Warpgate refuses never reaches the
//! target, so the long poll would run on and the client would wait for it for as long as its
//! operation timeout (or for ever, where it polls again). The refusal therefore ends the
//! polls on that shell, and each is answered with the routine end of a long poll.
//!
//! The polls of one session are registered here, from other connections than the one the
//! `Disconnect` arrives on.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio_util::sync::CancellationToken;

/// The id of a shell as a client may spell it: ids compare without regard to case.
fn key(shell_id: &str) -> String {
    shell_id.to_ascii_lowercase()
}

#[derive(Default)]
struct Polls {
    next: u64,
    by_shell: HashMap<String, Vec<(u64, CancellationToken)>>,
}

/// The `Receive` requests of one session that wait on the target.
#[derive(Clone, Default)]
pub struct PendingReceives {
    polls: Arc<Mutex<Polls>>,
}

/// One registered `Receive`. Dropping it removes the registration.
pub struct PendingReceive {
    owner: PendingReceives,
    shell: String,
    id: u64,
    ended: CancellationToken,
}

impl PendingReceives {
    /// Registers a `Receive` of `shell_id` that is about to wait on the target.
    pub fn register(&self, shell_id: &str) -> PendingReceive {
        let ended = CancellationToken::new();
        let shell = key(shell_id);
        let mut polls = self
            .polls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        polls.next += 1;
        let id = polls.next;
        polls
            .by_shell
            .entry(shell.clone())
            .or_default()
            .push((id, ended.clone()));
        PendingReceive {
            owner: self.clone(),
            shell,
            id,
            ended,
        }
    }

    /// Ends the polls waiting on `shell_id`; how many there were.
    pub fn end_shell(&self, shell_id: &str) -> usize {
        let polls = self
            .polls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(waiting) = polls.by_shell.get(&key(shell_id)) else {
            return 0;
        };
        for (_, token) in waiting {
            token.cancel();
        }
        waiting.len()
    }
}

impl PendingReceive {
    /// Whether the shell was already disconnected.
    pub fn is_ended(&self) -> bool {
        self.ended.is_cancelled()
    }

    /// Completes when the shell was disconnected while this request waits.
    pub async fn ended(&self) {
        self.ended.cancelled().await;
    }
}

impl Drop for PendingReceive {
    fn drop(&mut self) {
        let mut polls = self
            .owner
            .polls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(waiting) = polls.by_shell.get_mut(&self.shell) {
            waiting.retain(|(id, _)| *id != self.id);
            if waiting.is_empty() {
                polls.by_shell.remove(&self.shell);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_disconnect_ends_the_polls_of_its_shell_and_no_others() {
        let polls = PendingReceives::default();
        let a = polls.register("AAAA-1");
        let a2 = polls.register("aaaa-1");
        let b = polls.register("BBBB-2");
        assert_eq!(polls.end_shell("aaaa-1"), 2);
        tokio::time::timeout(std::time::Duration::from_secs(1), a.ended())
            .await
            .expect("ended");
        tokio::time::timeout(std::time::Duration::from_secs(1), a2.ended())
            .await
            .expect("ended");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), b.ended())
                .await
                .is_err()
        );
    }

    #[test]
    fn a_poll_registered_before_the_disconnect_sees_it_when_checked_later() {
        let polls = PendingReceives::default();
        let a = polls.register("s");
        assert!(!a.is_ended());
        assert_eq!(polls.end_shell("S"), 1);
        assert!(a.is_ended());
    }

    #[test]
    fn a_poll_that_is_done_is_no_longer_registered() {
        let polls = PendingReceives::default();
        let a = polls.register("s");
        drop(a);
        assert_eq!(polls.end_shell("s"), 0);
        assert!(polls.polls.lock().unwrap().by_shell.is_empty());
    }
}
