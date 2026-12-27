//! An in-memory table of shells, with the same rules as the database one, for tests that need a
//! shell state without a database.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use uuid::Uuid;
use warpgate_common::{TargetId, UserId};
use warpgate_winrm_soap::ShellKind;

use super::{
    AttachedShell, EndingSet, MAX_COMMANDS_PER_SHELL, MAX_SHELLS_PER_USER_TARGET, SHELL_TTL,
    normalise,
};
use crate::state::{EndingToken, Ownership, ShellAccess, ShellEffect, ShellOwner};

struct ShellEntry {
    created: Instant,
    /// The correlated session whose connections last named this shell
    session: Option<Uuid>,
    /// The client sent `Disconnect` and no session has `Reconnect`ed it since:
    /// the shell is meant to outlive its session
    detached: bool,
    resource_uri: Option<String>,
    /// What the `ResourceUri` of the `Create` says the shell is, when it had one
    kind: Option<ShellKind>,
    /// The client's WS-Man `SessionId` header, which the target binds the shell to
    client_session_id: Option<String>,
    /// Commands that were started and not seen to end
    commands: BTreeSet<String>,
}

#[derive(Default)]
pub struct ShellRegistry {
    owners: Mutex<HashMap<(UserId, TargetId), HashMap<String, ShellEntry>>>,
    ending: Arc<EndingSet>,
}

impl ShellRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// `user` created `shell_id` on `target`, in no session in particular
    /// (such a shell is never cleaned up on a kill).
    pub fn register(&self, user: UserId, target: TargetId, shell_id: &str) {
        self.register_in(user, target, shell_id, None, None);
    }

    /// `user` created `shell_id` (of resource `resource_uri`) on `target`
    /// through the correlated session `session`.
    pub fn register_in(
        &self,
        user: UserId,
        target: TargetId,
        shell_id: &str,
        session: Option<Uuid>,
        resource_uri: Option<&str>,
    ) {
        self.apply(
            ShellOwner { user, target },
            &ShellEffect::Register {
                shell_id: shell_id.to_owned(),
                resource_uri: resource_uri.map(str::to_owned),
                client_session_id: None,
                session,
            },
        );
    }

    /// Applies one effect of an audited answer. The calls below are the same
    /// effects, one at a time.
    pub fn apply(&self, who: ShellOwner, effect: &ShellEffect) {
        let ShellOwner { user, target } = who;
        match effect {
            ShellEffect::Register {
                shell_id,
                resource_uri,
                client_session_id,
                session,
            } => self.insert(
                who,
                shell_id,
                *session,
                resource_uri.as_deref(),
                client_session_id.as_deref(),
            ),
            ShellEffect::Attach {
                shell_id,
                session_id,
                client_session_id,
            } => self.with_shell(user, target, shell_id, |shell| {
                shell.session = Some(*session_id);
                shell.detached = false;
                if let Some(id) = client_session_id {
                    shell.client_session_id = Some(id.clone());
                }
            }),
            ShellEffect::Detach { shell_id } => {
                self.with_shell(user, target, shell_id, |shell| shell.detached = true);
            }
            ShellEffect::CommandStarted {
                shell_id,
                command_id,
            } => self.with_shell(user, target, shell_id, |shell| {
                if shell.commands.len() < MAX_COMMANDS_PER_SHELL {
                    shell.commands.insert(normalise(command_id));
                }
            }),
            ShellEffect::CommandEnded {
                shell_id,
                command_id,
            } => self.with_shell(user, target, shell_id, |shell| {
                shell.commands.remove(&normalise(command_id));
            }),
            ShellEffect::Delete { shell_id } => self.remove(who, shell_id),
        }
    }

    fn insert(
        &self,
        who: ShellOwner,
        shell_id: &str,
        session: Option<Uuid>,
        resource_uri: Option<&str>,
        client_session_id: Option<&str>,
    ) {
        let Ok(mut owners) = self.owners.lock() else {
            return;
        };
        let shells = owners.entry((who.user, who.target)).or_default();
        let now = Instant::now();
        shells.retain(|_, shell| now.duration_since(shell.created) < SHELL_TTL);
        while shells.len() >= MAX_SHELLS_PER_USER_TARGET {
            let Some(oldest) = shells
                .iter()
                .min_by_key(|(_, shell)| shell.created)
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            shells.remove(&oldest);
        }
        shells.insert(
            normalise(shell_id),
            ShellEntry {
                created: now,
                session,
                detached: false,
                resource_uri: resource_uri.map(str::to_owned),
                kind: resource_uri.map(ShellKind::from_resource_uri),
                client_session_id: client_session_id.map(str::to_owned),
                commands: BTreeSet::new(),
            },
        );
    }

    /// What is known of `shell_id` for `who`: whether `who` created it, what
    /// kind of shell it is, and whether it is being closed.
    pub fn access(&self, who: ShellOwner, shell_id: &str) -> ShellAccess {
        let ending = self.ending.contains(shell_id);
        let unknown = ShellAccess {
            ending,
            ..ShellAccess::UNKNOWN
        };
        let Ok(owners) = self.owners.lock() else {
            return unknown;
        };
        let id = normalise(shell_id);
        let live = |shell: &&ShellEntry| shell.created.elapsed() < SHELL_TTL;
        if let Some(shell) = owners
            .get(&(who.user, who.target))
            .and_then(|shells| shells.get(&id))
            .filter(live)
        {
            return ShellAccess {
                ownership: Ownership::Owner,
                kind: shell.kind.clone(),
                ending,
            };
        }
        owners
            .values()
            .filter_map(|shells| shells.get(&id))
            .find(live)
            .map_or(unknown, |shell| ShellAccess {
                ownership: Ownership::NotOwner,
                kind: shell.kind.clone(),
                ending,
            })
    }

    /// Marks `shell_id` as being closed until the token is dropped.
    pub fn mark_ending(&self, who: ShellOwner, shell_id: &str) -> EndingToken {
        self.ending.mark(who, shell_id)
    }

    fn with_shell(
        &self,
        user: UserId,
        target: TargetId,
        shell_id: &str,
        change: impl FnOnce(&mut ShellEntry),
    ) {
        let Ok(mut owners) = self.owners.lock() else {
            return;
        };
        if let Some(shell) = owners
            .get_mut(&(user, target))
            .and_then(|shells| shells.get_mut(&normalise(shell_id)))
        {
            change(shell);
        }
    }

    /// A request of `session` names the shell: it is in use by that session
    /// now (this is how a shell that a client `Reconnect`ed in a new session
    /// moves to it, and out of the reach of the old session's cleanup).
    pub fn attach(&self, user: UserId, target: TargetId, shell_id: &str, session: Uuid) {
        self.apply(
            ShellOwner { user, target },
            &ShellEffect::Attach {
                shell_id: shell_id.to_owned(),
                session_id: session,
                client_session_id: None,
            },
        );
    }

    /// The `SessionId` the client's last request for the shell carried.
    pub fn set_client_session(&self, user: UserId, target: TargetId, shell_id: &str, id: &str) {
        self.with_shell(user, target, shell_id, |shell| {
            shell.client_session_id = Some(id.to_owned());
        });
    }

    /// The client `Disconnect`ed the shell on purpose: it stays on the target
    /// for a later `Reconnect`, and no cleanup touches it.
    pub fn detach(&self, user: UserId, target: TargetId, shell_id: &str) {
        self.apply(
            ShellOwner { user, target },
            &ShellEffect::Detach {
                shell_id: shell_id.to_owned(),
            },
        );
    }

    /// A command was started in the shell.
    pub fn command_started(&self, user: UserId, target: TargetId, shell_id: &str, command: &str) {
        self.apply(
            ShellOwner { user, target },
            &ShellEffect::CommandStarted {
                shell_id: shell_id.to_owned(),
                command_id: command.to_owned(),
            },
        );
    }

    /// A command ended or was signalled.
    pub fn command_ended(&self, user: UserId, target: TargetId, shell_id: &str, command: &str) {
        self.apply(
            ShellOwner { user, target },
            &ShellEffect::CommandEnded {
                shell_id: shell_id.to_owned(),
                command_id: command.to_owned(),
            },
        );
    }

    /// Removes and returns the shells that `session` used last and that are not
    /// detached: the ones to clean up when that session is killed. They are
    /// forgotten here whatever the cleanup achieves, so that nobody can
    /// reattach to a shell that is being torn down.
    ///
    /// A shell that another session has named since (a `Reconnect`), or that
    /// the client detached, is not returned and stays.
    pub fn take_attached(&self, session: Uuid) -> Vec<AttachedShell> {
        let Ok(mut owners) = self.owners.lock() else {
            return Vec::new();
        };
        let mut taken = Vec::new();
        for ((user, target), shells) in owners.iter_mut() {
            shells.retain(|shell_id, shell| {
                let mine = shell.session == Some(session)
                    && !shell.detached
                    && shell.created.elapsed() < SHELL_TTL;
                if mine {
                    taken.push(AttachedShell {
                        user: *user,
                        target: *target,
                        shell_id: shell_id.clone(),
                        resource_uri: shell.resource_uri.clone(),
                        client_session_id: shell.client_session_id.clone(),
                        commands: shell.commands.iter().cloned().collect(),
                        needs_credential: false,
                    });
                }
                !mine
            });
        }
        owners.retain(|_, shells| !shells.is_empty());
        taken
    }

    /// Whether `user` created `shell_id` on `target`. Unknown shells are not
    /// owned by anyone: a shell Warpgate did not see being created cannot be
    /// used through it.
    pub fn is_owner(&self, user: UserId, target: TargetId, shell_id: &str) -> bool {
        let Ok(owners) = self.owners.lock() else {
            return false;
        };
        owners
            .get(&(user, target))
            .and_then(|shells| shells.get(&normalise(shell_id)))
            .is_some_and(|shell| shell.created.elapsed() < SHELL_TTL)
    }

    /// The shell was deleted on the target.
    pub fn forget(&self, user: UserId, target: TargetId, shell_id: &str) {
        self.apply(
            ShellOwner { user, target },
            &ShellEffect::Delete {
                shell_id: shell_id.to_owned(),
            },
        );
    }

    fn remove(&self, who: ShellOwner, shell_id: &str) {
        let Ok(mut owners) = self.owners.lock() else {
            return;
        };
        if let Some(shells) = owners.get_mut(&(who.user, who.target)) {
            shells.remove(&normalise(shell_id));
            if shells.is_empty() {
                owners.remove(&(who.user, who.target));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn ids() -> (UserId, UserId, TargetId, TargetId) {
        (
            UserId(Uuid::new_v4()),
            UserId(Uuid::new_v4()),
            TargetId(Uuid::new_v4()),
            TargetId(Uuid::new_v4()),
        )
    }

    #[test]
    fn only_the_creating_user_and_target_own_a_shell() {
        let (alice, bob, web, db) = ids();
        let shells = ShellRegistry::new();
        shells.register(alice, web, "AAAA-1");
        assert!(shells.is_owner(alice, web, "aaaa-1"), "case-insensitive");
        assert!(!shells.is_owner(bob, web, "AAAA-1"));
        assert!(!shells.is_owner(alice, db, "AAAA-1"));
        assert!(!shells.is_owner(alice, web, "AAAA-2"));
    }

    #[test]
    fn a_kill_takes_only_the_shells_the_session_uses() {
        let (alice, _, web, db) = ids();
        let (killed, other) = (Uuid::new_v4(), Uuid::new_v4());
        let shells = ShellRegistry::new();
        shells.register_in(alice, web, "mine", Some(killed), Some("uri"));
        shells.register_in(alice, db, "mine-too", Some(killed), None);
        shells.register_in(alice, web, "other-session", Some(other), None);
        shells.register(alice, web, "no-session");
        shells.register_in(alice, web, "detached", Some(killed), None);
        shells.detach(alice, web, "DETACHED");
        shells.register_in(alice, web, "moved", Some(killed), None);
        shells.attach(alice, web, "moved", other);
        shells.command_started(alice, web, "MINE", "cmd-1");
        shells.command_started(alice, web, "mine", "cmd-2");
        shells.command_ended(alice, web, "mine", "CMD-2");

        let mut taken = shells.take_attached(killed);
        taken.sort_by(|a, b| a.shell_id.cmp(&b.shell_id));
        assert_eq!(
            taken
                .iter()
                .map(|s| s.shell_id.as_str())
                .collect::<Vec<_>>(),
            ["MINE", "MINE-TOO"]
        );
        assert_eq!(taken[0].resource_uri.as_deref(), Some("uri"));
        assert_eq!(taken[0].commands, ["CMD-1"]);
        // forgotten at once, the others stay
        assert!(!shells.is_owner(alice, web, "mine"));
        assert!(shells.is_owner(alice, web, "other-session"));
        assert!(shells.is_owner(alice, web, "no-session"));
        assert!(shells.is_owner(alice, web, "detached"));
        assert!(shells.is_owner(alice, web, "moved"));
        assert!(shells.take_attached(killed).is_empty());
        // a Reconnect brings a detached shell back under a session
        shells.attach(alice, web, "detached", other);
        let again: Vec<_> = shells
            .take_attached(other)
            .into_iter()
            .map(|s| s.shell_id)
            .collect();
        assert!(again.contains(&"DETACHED".to_owned()));
    }

    #[test]
    fn a_deleted_shell_is_forgotten() {
        let (alice, _, web, _) = ids();
        let shells = ShellRegistry::new();
        shells.register(alice, web, "S");
        shells.forget(alice, web, "s");
        assert!(!shells.is_owner(alice, web, "S"));
    }

    #[test]
    fn the_oldest_shells_make_room() {
        let (alice, _, web, _) = ids();
        let shells = ShellRegistry::new();
        for i in 0..=MAX_SHELLS_PER_USER_TARGET {
            shells.register(alice, web, &format!("S{i}"));
        }
        assert!(shells.is_owner(alice, web, &format!("S{MAX_SHELLS_PER_USER_TARGET}")));
        assert!(!shells.is_owner(alice, web, "S0"));
    }

    #[test]
    fn the_kind_is_stored_from_the_create() {
        let (alice, _, web, _) = ids();
        let who = ShellOwner {
            user: alice,
            target: web,
        };
        let shells = ShellRegistry::new();
        shells.register_in(
            alice,
            web,
            "P",
            None,
            Some("http://schemas.microsoft.com/powershell/Microsoft.PowerShell"),
        );
        shells.register_in(
            alice,
            web,
            "C",
            None,
            Some("http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd"),
        );
        shells.register(alice, web, "N");
        assert!(
            shells
                .access(who, "p")
                .kind
                .is_some_and(|k| k.is_powershell())
        );
        assert_eq!(shells.access(who, "c").kind, Some(ShellKind::WinRsCmd));
        assert_eq!(shells.access(who, "n").kind, None);
        assert_eq!(shells.access(who, "x").ownership, Ownership::Unknown);
        assert_eq!(shells.access(who, "x").kind, None);
    }
}
