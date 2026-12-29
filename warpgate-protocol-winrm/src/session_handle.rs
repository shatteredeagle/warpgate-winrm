use std::fmt;
use std::sync::{Arc, OnceLock};

use tokio_util::sync::CancellationToken;
use warpgate_core::{CloseCause, SessionHandle};

/// Why a correlated session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// A recording could not be written, so nothing more may be relayed
    RecordingFailed,
    /// The audit of the session failed (its observer was left poisoned), so nothing more may be
    /// relayed
    AuditFailed,
    /// An administrator closed the session
    AdminKill,
    /// No connection was attached for the idle grace
    Idle,
    /// The node that owned the session was stopping
    Shutdown,
    /// The node that owned the session was lost, and its sessions were ended for it
    NodeLost,
    /// A login of the session was looked up again and is no longer allowed (the user is locked
    /// or kept out by the address ranges, the ticket expired or was deleted, the password
    /// changed, the account or the Kerberos credential is gone). The whole session ends, with
    /// all its connections and its shells.
    LoginRevoked,
}

impl fmt::Display for EndReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RecordingFailed => "recording failed",
            Self::AuditFailed => "audit failed",
            Self::AdminKill => "ended by an administrator",
            Self::Idle => "idle",
            Self::Shutdown => "the node was shutting down",
            Self::NodeLost => "the node that owned the session was lost",
            Self::LoginRevoked => "a login of the session is no longer allowed",
        })
    }
}

/// The token of a correlated session together with the reason it was
/// cancelled. Whoever ends the session through [`SessionEnd::end`] names the
/// reason first, so a consumer woken by the token can tell why (and, say,
/// release the session's shells before the session goes away). The first reason
/// recorded wins. A token cancelled without one (the admin's close of the user
/// session, which holds the bare token) reads as [`EndReason::AdminKill`].
#[derive(Clone, Debug)]
pub struct SessionEnd {
    token: CancellationToken,
    reason: Arc<OnceLock<EndReason>>,
}

impl SessionEnd {
    pub fn new(token: CancellationToken) -> Self {
        Self {
            token,
            reason: Arc::default(),
        }
    }

    pub fn token(&self) -> &CancellationToken {
        &self.token
    }

    /// Ends the session for `reason`.
    pub fn end(&self, reason: EndReason) {
        let _ = self.reason.set(reason);
        self.token.cancel();
    }

    /// Ends the session for `reason`, and runs `announce` first when this call is the one
    /// that names the reason: whichever path sees a failure first announces it, once.
    pub fn end_once(&self, reason: EndReason, announce: impl FnOnce()) {
        if self.reason.set(reason).is_ok() {
            announce();
        }
        self.token.cancel();
    }

    /// Whether the session has ended. Set before anything that reacts to the
    /// end (the shell cleanup) runs.
    pub fn is_ended(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Why the session ended, or `None` while it has not.
    pub fn reason(&self) -> Option<EndReason> {
        match self.reason.get() {
            Some(reason) => Some(*reason),
            None => self.token.is_cancelled().then_some(EndReason::AdminKill),
        }
    }
}

/// Lets the node end a WinRM session from outside: closing it names the
/// reason on the session's [`SessionEnd`] and cancels its token, which cancels
/// every in-flight request that holds it.
pub struct WinRmSessionHandle {
    end: SessionEnd,
}

impl WinRmSessionHandle {
    /// Return a handle and the end it closes. Whoever reacts to the end reads
    /// the reason from it.
    pub fn new() -> (Self, SessionEnd) {
        let end = SessionEnd::new(CancellationToken::new());
        (Self { end: end.clone() }, end)
    }
}

impl SessionHandle for WinRmSessionHandle {
    fn close(&mut self) {
        self.close_for(CloseCause::Requested);
    }

    fn close_for(&mut self, cause: CloseCause) {
        self.end.end(match cause {
            CloseCause::Requested => EndReason::AdminKill,
            CloseCause::NodeLost => EndReason::NodeLost,
            CloseCause::Shutdown => EndReason::Shutdown,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_is_visible_with_its_reason() {
        let end = SessionEnd::new(CancellationToken::new());
        assert!(!end.is_ended());
        assert_eq!(end.reason(), None);
        end.end(EndReason::RecordingFailed);
        assert!(end.is_ended());
        assert_eq!(end.reason(), Some(EndReason::RecordingFailed));
        // the first reason wins
        end.end(EndReason::Idle);
        assert_eq!(end.reason(), Some(EndReason::RecordingFailed));
    }

    #[test]
    fn a_cancelled_token_is_an_ended_session() {
        let token = CancellationToken::new();
        let end = SessionEnd::new(token.clone());
        let seen_by_a_clone = end.clone();
        token.cancel();
        assert!(end.is_ended() && seen_by_a_clone.is_ended());
        assert_eq!(end.reason(), Some(EndReason::AdminKill));
    }

    #[test]
    fn close_cancels_token() {
        let (mut handle, end) = WinRmSessionHandle::new();
        assert!(!end.is_ended());
        handle.close();
        assert!(end.token().is_cancelled());
        assert_eq!(end.reason(), Some(EndReason::AdminKill));
    }

    #[test]
    fn a_close_for_a_lost_node_names_it() {
        let (mut handle, end) = WinRmSessionHandle::new();
        handle.close_for(CloseCause::NodeLost);
        assert!(end.token().is_cancelled());
        assert_eq!(end.reason(), Some(EndReason::NodeLost));
    }

    #[test]
    fn the_first_reason_stays_when_a_close_follows() {
        let (mut handle, end) = WinRmSessionHandle::new();
        end.end(EndReason::NodeLost);
        handle.close();
        assert_eq!(end.reason(), Some(EndReason::NodeLost));
        let (mut handle, end) = WinRmSessionHandle::new();
        handle.close();
        end.end(EndReason::NodeLost);
        assert_eq!(end.reason(), Some(EndReason::AdminKill));
    }
}
