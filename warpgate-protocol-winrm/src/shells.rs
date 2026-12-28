//! What the shell state keeps for a shell, and the limits that apply to it.
//!
//! A ShellId is not a credential. Every WinRM target has one stored Windows
//! account, so on the Windows side any connection may touch any shell of that
//! account. Warpgate therefore binds each shell to the user and target that
//! created it and refuses other users' requests that name it.
//!
//! Ownership is per (user, target), not per correlated session: PowerShell
//! opens several connections, and a user may `Disconnect` in one Warpgate
//! session and `Reconnect` from another (a new window, another source address).
//! The same user on the same target may do that; no other user ever may.
//!
//! A shell also remembers which correlated session last used it
//! (`session`, the user session id Warpgate shows in the admin UI) and whether
//! the client detached it with `Disconnect`. That is what decides which shells
//! are cleaned up when a session is killed: see [`AttachedShell`]. The table
//! is [`DbState`](crate::DbState); a shell is forgotten when its `Delete`
//! succeeds or after [`SHELL_TTL`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use warpgate_common::{TargetId, UserId};

use crate::state::{EndingToken, ShellOwner};

#[cfg(any(test, feature = "test-support"))]
mod registry;
#[cfg(any(test, feature = "test-support"))]
pub use registry::ShellRegistry;

/// How long a shell stays attributable. Windows closes an idle shell after its
/// own timeout (two hours by default, configurable up to days).
pub const SHELL_TTL: Duration = Duration::from_hours(168);
/// Most shells remembered per (user, target). The oldest go first.
pub const MAX_SHELLS_PER_USER_TARGET: usize = 1024;
/// Most running commands remembered per shell (for the cleanup's `Signal`s).
pub const MAX_COMMANDS_PER_SHELL: usize = 64;

/// A shell that a session left behind when it ended, which its cleanup closes on the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachedShell {
    pub user: UserId,
    pub target: TargetId,
    pub shell_id: String,
    pub resource_uri: Option<String>,
    pub client_session_id: Option<String>,
    pub commands: Vec<String>,
    /// Only a credential that was supplied for the connection and is held in memory
    /// could close it (see [`warpgate_db_entities::WinRmShell::Model::needs_credential`])
    pub needs_credential: bool,
}

/// The shells being closed, with how many marks each has.
#[derive(Default)]
pub(crate) struct EndingSet(Mutex<HashMap<(ShellOwner, String), usize>>);

impl EndingSet {
    pub(crate) fn mark(self: &Arc<Self>, who: ShellOwner, shell_id: &str) -> EndingToken {
        let key = (who, normalise(shell_id));
        *self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key.clone())
            .or_default() += 1;
        let set = self.clone();
        EndingToken::new(move || {
            let mut marks = set.0.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(count) = marks.get_mut(&key) {
                *count -= 1;
                if *count == 0 {
                    marks.remove(&key);
                }
            }
        })
    }

    pub(crate) fn contains(&self, shell_id: &str) -> bool {
        let id = normalise(shell_id);
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .any(|(_, marked)| *marked == id)
    }
}

/// ShellIds are GUID strings that Windows compares without regard to case.
pub(crate) fn normalise(shell_id: &str) -> String {
    shell_id.trim().to_ascii_uppercase()
}
