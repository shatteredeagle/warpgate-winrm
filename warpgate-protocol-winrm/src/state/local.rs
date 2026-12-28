//! A shell state that lives in memory and never fails, for tests that need one without a
//! database.

use std::sync::Arc;

use super::{EndingToken, ShellAccess, ShellEffect, ShellOwner, StateFailed, StatePort};
use crate::shells::ShellRegistry;

/// The in-memory registry as a [`StatePort`]. Never fails.
#[derive(Clone, Default)]
pub struct LocalState {
    shells: Arc<ShellRegistry>,
}

impl LocalState {
    pub fn new(shells: Arc<ShellRegistry>) -> Self {
        Self { shells }
    }
}

impl StatePort for LocalState {
    async fn prepare(
        &self,
        who: ShellOwner,
        shell_id: Option<&str>,
    ) -> Result<ShellAccess, StateFailed> {
        Ok(shell_id.map_or(ShellAccess::UNKNOWN, |id| self.shells.access(who, id)))
    }

    fn enqueue(&self, who: ShellOwner, effects: Vec<ShellEffect>) {
        for effect in &effects {
            self.shells.apply(who, effect);
        }
    }

    async fn persist(&self, who: ShellOwner, effects: Vec<ShellEffect>) -> Result<(), StateFailed> {
        for effect in &effects {
            self.shells.apply(who, effect);
        }
        Ok(())
    }

    fn ending(&self, who: ShellOwner, shell_id: &str) -> EndingToken {
        self.shells.mark_ending(who, shell_id)
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use warpgate_common::{TargetId, UserId};
    use warpgate_winrm_soap::ShellKind;

    use super::*;
    use crate::state::Ownership;

    fn owner() -> ShellOwner {
        ShellOwner {
            user: UserId(Uuid::new_v4()),
            target: TargetId(Uuid::new_v4()),
        }
    }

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

    #[tokio::test]
    async fn the_registry_and_the_events_classify_a_uri_alike() {
        // one classifier: whatever the soap crate says of a URI is what the
        // registry stores and what `prepare` reports
        let state = LocalState::default();
        let who = owner();
        let uris = [
            PS,
            CMD,
            "http://schemas.microsoft.com/powershell/",
            "http://schemas.microsoft.com/powershell/Microsoft.PowerShell/",
            " http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd ",
            "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd/",
            "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2",
            "",
        ];
        for (n, uri) in uris.into_iter().enumerate() {
            let id = format!("S{n}");
            state
                .persist(who, vec![register(&id, uri, Uuid::new_v4())])
                .await
                .unwrap();
            let access = state.prepare(who, Some(&id)).await.unwrap();
            assert_eq!(
                access.kind,
                Some(ShellKind::from_resource_uri(uri)),
                "{uri:?}"
            );
        }
        let empty_configuration = state.prepare(who, Some("S2")).await.unwrap().kind;
        assert!(matches!(
            empty_configuration,
            Some(ShellKind::PowerShell { .. })
        ));
        let blanks = state.prepare(who, Some("S4")).await.unwrap().kind;
        assert_eq!(blanks, Some(ShellKind::Other));
    }

    #[tokio::test]
    async fn prepare_tells_owner_stranger_and_unknown_apart() {
        let state = LocalState::default();
        let (alice, bob) = (owner(), owner());
        let session = Uuid::new_v4();
        let unknown = state.prepare(alice, Some("S1")).await.unwrap();
        assert_eq!(unknown, ShellAccess::UNKNOWN);

        state
            .persist(alice, vec![register("S1", PS, session)])
            .await
            .unwrap();
        let mine = state.prepare(alice, Some("s1")).await.unwrap();
        assert_eq!(mine.ownership, Ownership::Owner);
        assert!(mine.kind.as_ref().is_some_and(ShellKind::is_powershell));
        assert!(!mine.ending);
        let theirs = state.prepare(bob, Some("S1")).await.unwrap();
        assert_eq!(theirs.ownership, Ownership::NotOwner);
        // the same user on another target does not own it either
        let elsewhere = ShellOwner {
            target: TargetId(Uuid::new_v4()),
            ..alice
        };
        assert_eq!(
            state
                .prepare(elsewhere, Some("S1"))
                .await
                .unwrap()
                .ownership,
            Ownership::NotOwner
        );

        state
            .persist(
                alice,
                vec![ShellEffect::Delete {
                    shell_id: "S1".into(),
                }],
            )
            .await
            .unwrap();
        assert_eq!(
            state.prepare(alice, Some("S1")).await.unwrap().ownership,
            Ownership::Unknown
        );
    }

    #[tokio::test]
    async fn prepare_for_a_create_with_and_without_an_id() {
        let state = LocalState::default();
        let who = owner();
        // a command shell's Create names no id: nothing to look up
        assert_eq!(
            state.prepare(who, None).await.unwrap(),
            ShellAccess::UNKNOWN
        );
        // a PowerShell Create names the id the client chose
        assert_eq!(
            state.prepare(who, Some("CHOSEN")).await.unwrap(),
            ShellAccess::UNKNOWN
        );
        state
            .persist(who, vec![register("CHOSEN", PS, Uuid::new_v4())])
            .await
            .unwrap();
        // the same id again is no longer free
        assert_eq!(
            state.prepare(who, Some("chosen")).await.unwrap().ownership,
            Ownership::Owner
        );
        assert_eq!(
            state.prepare(who, None).await.unwrap(),
            ShellAccess::UNKNOWN
        );
    }

    #[tokio::test]
    async fn effects_apply_in_the_order_given() {
        let shells = Arc::new(ShellRegistry::new());
        let state = LocalState::new(shells.clone());
        let who = owner();
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        let id = || "S".to_owned();
        let command_id = || "C".to_owned();

        // detach then attach: the shell is back under `second`
        state
            .persist(
                who,
                vec![
                    register("S", CMD, first),
                    ShellEffect::Detach { shell_id: id() },
                    attach("S", second, None),
                    ShellEffect::CommandStarted {
                        shell_id: id(),
                        command_id: command_id(),
                    },
                ],
            )
            .await
            .unwrap();
        assert!(shells.take_attached(first).is_empty());
        let taken = shells.take_attached(second);
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].commands, ["C"]);
        assert_eq!(taken[0].client_session_id.as_deref(), Some("uuid:client"));

        // attach then detach: the shell stays detached and out of any cleanup
        state
            .persist(
                who,
                vec![
                    register("S", CMD, first),
                    attach("S", second, None),
                    ShellEffect::Detach { shell_id: id() },
                ],
            )
            .await
            .unwrap();
        assert!(shells.take_attached(second).is_empty());
        assert!(shells.is_owner(who.user, who.target, "S"));

        // an effect for a shell that is not there changes nothing, and a delete
        // followed by a register leaves the new shell
        state
            .persist(
                who,
                vec![
                    ShellEffect::Delete { shell_id: id() },
                    ShellEffect::CommandEnded {
                        shell_id: id(),
                        command_id: command_id(),
                    },
                    register("S", PS, first),
                ],
            )
            .await
            .unwrap();
        assert!(
            state
                .prepare(who, Some("S"))
                .await
                .unwrap()
                .kind
                .is_some_and(|kind| kind.is_powershell())
        );
    }

    #[tokio::test]
    async fn enqueue_and_persist_apply_in_one_order() {
        let shells = Arc::new(ShellRegistry::new());
        let state = LocalState::new(shells.clone());
        let who = owner();
        let (first, second, third) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        state
            .persist(who, vec![register("S", CMD, first)])
            .await
            .unwrap();

        // request effects land as soon as they are enqueued, without an await
        state.enqueue(
            who,
            vec![ShellEffect::Detach {
                shell_id: "S".into(),
            }],
        );
        assert!(shells.take_attached(first).is_empty());
        state.enqueue(
            who,
            vec![
                attach("S", second, None),
                ShellEffect::Detach {
                    shell_id: "S".into(),
                },
            ],
        );
        assert!(shells.take_attached(second).is_empty());

        // a later effect, whichever path it takes, wins over an earlier one
        state.enqueue(who, vec![attach("S", second, None)]);
        state
            .persist(who, vec![attach("S", third, None)])
            .await
            .unwrap();
        state.enqueue(
            who,
            vec![ShellEffect::Delete {
                shell_id: "S".into(),
            }],
        );
        assert!(shells.take_attached(third).is_empty());
        assert!(!shells.is_owner(who.user, who.target, "S"));

        // an enqueued effect never inserts
        state.enqueue(who, vec![attach("MISSING", second, Some("uuid:x"))]);
        assert!(!shells.is_owner(who.user, who.target, "MISSING"));
    }

    #[tokio::test]
    async fn attach_sets_the_client_session_id_of_an_existing_shell() {
        let shells = Arc::new(ShellRegistry::new());
        let state = LocalState::new(shells.clone());
        let who = owner();
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        state
            .persist(who, vec![register("S", CMD, first)])
            .await
            .unwrap();

        // no id on the request leaves the stored one alone
        state.enqueue(who, vec![attach("S", first, None)]);
        // a new one replaces it
        state.enqueue(who, vec![attach("S", second, Some("uuid:reconnected"))]);
        let taken = shells.take_attached(second);
        assert_eq!(taken.len(), 1);
        assert_eq!(
            taken[0].client_session_id.as_deref(),
            Some("uuid:reconnected")
        );

        state
            .persist(who, vec![register("T", CMD, first)])
            .await
            .unwrap();
        state.enqueue(who, vec![attach("T", first, None)]);
        assert_eq!(
            shells.take_attached(first)[0].client_session_id.as_deref(),
            Some("uuid:client")
        );
    }

    #[tokio::test]
    async fn ending_blocks_until_the_token_is_dropped() {
        let state = LocalState::default();
        let (alice, bob) = (owner(), owner());
        assert!(!state.prepare(alice, Some("S")).await.unwrap().ending);

        let token = state.ending(alice, "s");
        assert!(state.prepare(alice, Some("S")).await.unwrap().ending);
        // the id is claimed, whoever asks
        assert!(state.prepare(bob, Some("S")).await.unwrap().ending);
        assert!(!state.prepare(alice, Some("OTHER")).await.unwrap().ending);
        // a Create without an id is never blocked by it
        assert!(!state.prepare(alice, None).await.unwrap().ending);

        // two marks: the id stays claimed until both are gone
        let second = state.ending(alice, "S");
        drop(token);
        assert!(state.prepare(alice, Some("S")).await.unwrap().ending);
        drop(second);
        assert!(!state.prepare(alice, Some("S")).await.unwrap().ending);
    }

    #[tokio::test]
    async fn ending_is_released_when_the_holder_panics() {
        let state = Arc::new(LocalState::default());
        let who = owner();
        let held = state.clone();
        let outcome = std::thread::spawn(move || {
            let _token = held.ending(who, "S");
            panic!("the compensation failed");
        })
        .join();
        assert!(outcome.is_err());
        assert!(!state.prepare(who, Some("S")).await.unwrap().ending);
        // and the mark can be taken again
        let _again = state.ending(who, "S");
        assert!(state.prepare(who, Some("S")).await.unwrap().ending);
    }
}
