//! Where the relay keeps what it learns about shells.
//!
//! The relay does not know whether shell state lives in this process or in a
//! database. Before a request is observed it asks [`StatePort::prepare`] what is
//! known of the shell it names; whatever the audit of the answer learns leaves
//! it as [`ShellEffect`]s, which [`StatePort::persist`] stores after the
//! recording is written and before the answer is released. What a request
//! changes is handed to [`StatePort::enqueue`] from inside the observer's
//! critical section, which keeps those effects in the order the observer
//! produced them.
//!
//! The state is [`DbState`](crate::DbState), which can fail: [`StateFailed`] then
//! tells the relay to refuse the request or the answer.

use std::future::Future;

use uuid::Uuid;
use warpgate_common::{TargetId, UserId};
use warpgate_winrm_soap::ShellKind;

/// The user and target a shell belongs to (or is claimed by).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ShellOwner {
    pub user: UserId,
    pub target: TargetId,
}

/// What the audit of an answer learned about a shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellEffect {
    /// The target created the shell. The only effect that must be stored
    /// before the answer is released.
    Register {
        shell_id: String,
        resource_uri: Option<String>,
        client_session_id: Option<String>,
        /// The correlated session whose connection created it
        session: Option<Uuid>,
    },
    /// A request of `session_id` names the shell. `client_session_id` is the
    /// WS-Man `SessionId` the request carried, which the target binds the shell
    /// to: a later `Delete` has to present the same one.
    Attach {
        shell_id: String,
        session_id: Uuid,
        client_session_id: Option<String>,
    },
    /// The client `Disconnect`ed the shell.
    Detach { shell_id: String },
    CommandStarted {
        shell_id: String,
        command_id: String,
    },
    CommandEnded {
        shell_id: String,
        command_id: String,
    },
    /// The shell was deleted on the target.
    Delete { shell_id: String },
}

impl ShellEffect {
    /// Whether a failure to store the effect must stop the answer.
    pub fn is_critical(&self) -> bool {
        matches!(self, Self::Register { .. })
    }
}

/// Whether the requesting owner created the shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ownership {
    Owner,
    /// Known, and created by someone else
    NotOwner,
    /// Not known at all (never an error of the store)
    Unknown,
}

/// What the store knows of the shell a request names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellAccess {
    pub ownership: Ownership,
    /// From the `ResourceUri` of the `Create`; `None` for a shell that is not
    /// known
    pub kind: Option<ShellKind>,
    /// The shell is being closed (a `Delete` is in flight, or a `Create` that was
    /// not committed is being undone): see [`StatePort::ending`]
    pub ending: bool,
}

impl ShellAccess {
    /// A shell the store has never heard of.
    pub const UNKNOWN: Self = Self {
        ownership: Ownership::Unknown,
        kind: None,
        ending: false,
    };
}

/// The name of a shell kind as the audit events carry it.
pub fn shell_kind_name(kind: Option<&ShellKind>) -> &'static str {
    match kind {
        Some(ShellKind::PowerShell { .. }) => "psrp",
        Some(ShellKind::WinRsCmd) => "cmd",
        Some(ShellKind::Other) => "other",
        None => "unknown",
    }
}

/// Marks a shell id as being closed until it is dropped. Dropping it, also while
/// unwinding, releases the mark.
#[must_use = "the mark is released when the token is dropped"]
pub struct EndingToken {
    release: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl EndingToken {
    pub fn new(release: impl FnOnce() + Send + Sync + 'static) -> Self {
        Self {
            release: Some(Box::new(release)),
        }
    }
}

impl std::fmt::Debug for EndingToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndingToken")
            .field("held", &self.release.is_some())
            .finish()
    }
}

impl Drop for EndingToken {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            release();
        }
    }
}

/// The store could not be reached or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the shell state is unavailable")]
pub struct StateFailed;

pub trait StatePort: Send + Sync {
    /// What is known of the shell a request names, asked before the request is
    /// observed. `shell_id` is the id the request carries: for a `Create` the
    /// one the client chose (PowerShell), `None` for a `Create` that names none
    /// (the target assigns the id of a command shell).
    fn prepare(
        &self,
        who: ShellOwner,
        shell_id: Option<&str>,
    ) -> impl Future<Output = Result<ShellAccess, StateFailed>> + Send;

    /// Stores the effects a request produced. Called from inside the observer's
    /// critical section, so it neither waits nor fails: an effect that cannot be
    /// stored is dropped and logged.
    fn enqueue(&self, who: ShellOwner, effects: Vec<ShellEffect>);

    /// Stores `effects` of one answer, in order. Awaited after the recording is
    /// written and before the answer is released.
    fn persist(
        &self,
        who: ShellOwner,
        effects: Vec<ShellEffect>,
    ) -> impl Future<Output = Result<(), StateFailed>> + Send;

    /// Marks `shell_id` as being closed on this node until the token is
    /// dropped: [`StatePort::prepare`] reports it as `ending`.
    fn ending(&self, who: ShellOwner, shell_id: &str) -> EndingToken;

    /// Removes the record of a shell that a `Create` stored or may have stored
    /// and that is being undone. Unlike a [`ShellEffect::Delete`] in
    /// [`StatePort::persist`], a failure is reported, so that the caller retries
    /// until the record is gone; a store with a queue for lossy effects does not
    /// queue this one.
    fn remove(
        &self,
        who: ShellOwner,
        shell_id: &str,
    ) -> impl Future<Output = Result<(), StateFailed>> + Send {
        self.persist(
            who,
            vec![ShellEffect::Delete {
                shell_id: shell_id.to_owned(),
            }],
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
mod local;
#[cfg(any(test, feature = "test-support"))]
pub use local::LocalState;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn register(shell_id: &str, uri: &str, session: Uuid) -> ShellEffect {
        ShellEffect::Register {
            shell_id: shell_id.into(),
            resource_uri: Some(uri.into()),
            client_session_id: Some("uuid:client".into()),
            session: Some(session),
        }
    }

    fn attach(shell_id: &str, session_id: Uuid, client_session_id: Option<&str>) -> ShellEffect {
        ShellEffect::Attach {
            shell_id: shell_id.into(),
            session_id,
            client_session_id: client_session_id.map(str::to_owned),
        }
    }

    const PS: &str = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";
    const CMD: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";

    #[test]
    fn the_kind_names_are_those_of_the_events() {
        let name =
            |uri: Option<&str>| shell_kind_name(uri.map(ShellKind::from_resource_uri).as_ref());
        assert_eq!(name(Some(PS)), "psrp");
        assert_eq!(name(Some(&CMD.to_ascii_uppercase())), "cmd");
        assert_eq!(
            name(Some(
                "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2"
            )),
            "other"
        );
        assert_eq!(name(None), "unknown");
    }

    #[test]
    fn a_token_releases_once() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        let token = EndingToken::new(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);
        drop(token);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn only_the_register_is_critical() {
        let session = Uuid::new_v4();
        assert!(register("S", PS, session).is_critical());
        for effect in [
            attach("S", session, None),
            ShellEffect::Detach {
                shell_id: "S".into(),
            },
            ShellEffect::Delete {
                shell_id: "S".into(),
            },
            ShellEffect::CommandStarted {
                shell_id: "S".into(),
                command_id: "C".into(),
            },
            ShellEffect::CommandEnded {
                shell_id: "S".into(),
                command_id: "C".into(),
            },
        ] {
            assert!(!effect.is_critical());
        }
    }
}
