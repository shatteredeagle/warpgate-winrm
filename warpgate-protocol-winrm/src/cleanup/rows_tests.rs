//! The cleanup of shell rows, against real databases (SQLite always, PostgreSQL
//! and MySQL when configured: see `shell_store::testing`).

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{NodeId, TargetId, UserId};

use super::*;
use crate::shell_store::testing::engines;
use crate::state::{Ownership, ShellEffect, ShellOwner, StatePort};

const PS: &str = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";

fn owner() -> ShellOwner {
    ShellOwner {
        user: UserId(Uuid::new_v4()),
        target: TargetId(Uuid::new_v4()),
    }
}

fn guid(n: u128) -> String {
    Uuid::from_u128(n).hyphenated().to_string().to_uppercase()
}

fn node() -> NodeId {
    NodeId(Uuid::new_v4())
}

async fn open(state: &DbState, who: ShellOwner, id: &str, session: Uuid) {
    state
        .persist(
            who,
            vec![ShellEffect::Register {
                shell_id: id.into(),
                resource_uri: Some(PS.into()),
                client_session_id: Some("uuid:client".into()),
                session: Some(session),
            }],
        )
        .await
        .unwrap();
}

fn policy(on_kill: bool, on_expiry: bool) -> WinRmPolicy {
    WinRmPolicy {
        cleanup_on_kill: on_kill,
        cleanup_on_expiry: on_expiry,
        ..WinRmPolicy::default()
    }
}

/// What a cleanup closed and reported.
#[derive(Default)]
struct Seen {
    closed: Mutex<Vec<String>>,
    reported: AtomicUsize,
}

async fn clean(
    state: &DbState,
    node: NodeId,
    session: Uuid,
    trigger: CleanupTrigger,
    policy: &WinRmPolicy,
    seen: &Seen,
    outcome: &CleanupOutcome,
) {
    let slots = Semaphore::new(MAX_PARALLEL_SESSIONS);
    clean_session_rows(
        state,
        node,
        &slots,
        session,
        trigger,
        policy,
        |shells, _| async move {
            let mut closed = seen.closed.lock().unwrap();
            closed.extend(shells.iter().map(|shell| shell.shell_id.clone()));
            vec![outcome.clone(); shells.len()]
        },
        |_, _| {
            seen.reported.fetch_add(1, Ordering::SeqCst);
        },
    )
    .await;
}

/// A kill whose `close` gives the other node its turn.
async fn kill_with_a_pause(state: &DbState, node: NodeId, session: Uuid, seen: &Seen) {
    let slots = Semaphore::new(MAX_PARALLEL_SESSIONS);
    clean_session_rows(
        state,
        node,
        &slots,
        session,
        CleanupTrigger::Kill,
        &policy(true, true),
        |shells, _| async move {
            seen.closed
                .lock()
                .unwrap()
                .extend(shells.iter().map(|shell| shell.shell_id.clone()));
            tokio::task::yield_now().await;
            vec![OK; shells.len()]
        },
        |_, _| {},
    )
    .await;
}

const OK: CleanupOutcome = CleanupOutcome::Ok {
    already_gone: false,
};

async fn rows_left(db: &sea_orm::DatabaseConnection, who: ShellOwner) -> usize {
    use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
    use warpgate_db_entities::WinRmShell;
    WinRmShell::Entity::find()
        .filter(WinRmShell::Column::UserId.eq(who.user))
        .filter(WinRmShell::Column::TargetId.eq(who.target))
        .count(db)
        .await
        .unwrap() as usize
}

async fn access(state: &DbState, who: ShellOwner, id: &str) -> Ownership {
    state.prepare(who, Some(id)).await.unwrap().ownership
}

#[tokio::test]
async fn a_kill_closes_the_shells_of_the_session_once() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let (killed, other) = (Uuid::new_v4(), Uuid::new_v4());
        for n in 1..=3 {
            open(&state, who, &guid(n), killed).await;
        }
        open(&state, who, &guid(10), other).await;
        open(&state, who, &guid(11), killed).await;
        state
            .persist(who, vec![ShellEffect::Detach { shell_id: guid(11) }])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let seen = Seen::default();
        clean(
            &state,
            node(),
            killed,
            CleanupTrigger::Kill,
            &policy(true, true),
            &seen,
            &OK,
        )
        .await;
        let mut closed = seen.closed.lock().unwrap().clone();
        closed.sort();
        assert_eq!(closed, [guid(1), guid(2), guid(3)], "{}", engine.name);
        assert_eq!(seen.reported.load(Ordering::SeqCst), 3);
        // the rows of the killed session are gone, a shell of another session and a
        // detached one stay
        assert_eq!(rows_left(&engine.db, who).await, 2, "{}", engine.name);
        assert_eq!(access(&state, who, &guid(1)).await, Ownership::Unknown);
        assert_eq!(access(&state, who, &guid(10)).await, Ownership::Owner);
        assert_eq!(access(&state, who, &guid(11)).await, Ownership::Owner);
        // a second run finds nothing
        let again = Seen::default();
        clean(
            &state,
            node(),
            killed,
            CleanupTrigger::Kill,
            &policy(true, true),
            &again,
            &OK,
        )
        .await;
        assert!(again.closed.lock().unwrap().is_empty());
        engine.finish().await;
    }
}

#[tokio::test]
async fn two_nodes_that_clean_the_same_session_close_each_shell_once() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let session = Uuid::new_v4();
        for n in 1..=12 {
            open(&state, who, &guid(n), session).await;
        }
        let seen = Seen::default();
        tokio::join!(
            kill_with_a_pause(&state, node(), session, &seen),
            kill_with_a_pause(&state, node(), session, &seen),
        );
        let mut closed = seen.closed.lock().unwrap().clone();
        closed.sort();
        let expected: Vec<_> = (1..=12).map(guid).collect();
        assert_eq!(closed, expected, "{}: each shell once", engine.name);
        assert_eq!(rows_left(&engine.db, who).await, 0);
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_kill_does_nothing_when_the_setting_is_off() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = Uuid::new_v4();
    open(&state, who, &guid(1), session).await;
    let seen = Seen::default();
    clean(
        &state,
        node(),
        session,
        CleanupTrigger::Kill,
        &policy(false, true),
        &seen,
        &OK,
    )
    .await;
    assert!(seen.closed.lock().unwrap().is_empty());
    // the shell can still be reconnected by the next session
    assert_eq!(access(&state, who, &guid(1)).await, Ownership::Owner);
}

/// A login that is no longer allowed ends the session and closes its shells, whatever the
/// setting "cleanup on kill" says; a kill with the setting off closes nothing.
#[tokio::test]
async fn a_revoked_login_closes_the_shells_even_with_cleanup_on_kill_off() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let (killed, revoked) = (Uuid::new_v4(), Uuid::new_v4());
        open(&state, who, &guid(1), killed).await;
        open(&state, who, &guid(2), revoked).await;
        let off = policy(false, false);

        let seen = Seen::default();
        clean(
            &state,
            node(),
            killed,
            CleanupTrigger::Kill,
            &off,
            &seen,
            &OK,
        )
        .await;
        assert!(seen.closed.lock().unwrap().is_empty(), "{}", engine.name);
        assert_eq!(rows_left(&engine.db, who).await, 2);

        let seen = Seen::default();
        clean(
            &state,
            node(),
            revoked,
            CleanupTrigger::LoginRevoked,
            &off,
            &seen,
            &OK,
        )
        .await;
        assert_eq!(
            seen.closed.lock().unwrap().as_slice(),
            [guid(2)],
            "{}",
            engine.name
        );
        assert_eq!(rows_left(&engine.db, who).await, 1);
        engine.finish().await;
    }
}

#[tokio::test]
async fn an_idle_end_keeps_the_shells_for_the_next_session() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let (idle, next) = (Uuid::new_v4(), Uuid::new_v4());
        open(&state, who, &guid(1), idle).await;
        open(&state, who, &guid(2), idle).await;
        // the end of the session let the rows go, as its transaction does when the
        // setting is off; nothing is left for the cleanup to take
        assert_eq!(state.release_session(idle).await.unwrap(), 2);
        let seen = Seen::default();
        clean(
            &state,
            node(),
            idle,
            CleanupTrigger::Expiry,
            &policy(true, false),
            &seen,
            &OK,
        )
        .await;
        assert!(seen.closed.lock().unwrap().is_empty(), "{}", engine.name);
        assert_eq!(rows_left(&engine.db, who).await, 2);
        // not tied to the ended session any more, so the sweeper does not see an
        // ended session with shells
        assert!(
            state
                .claim_unclaimed(node(), idle)
                .await
                .unwrap()
                .is_empty()
        );
        // the next session picks them up
        assert_eq!(access(&state, who, &guid(1)).await, Ownership::Owner);
        state.enqueue(
            who,
            vec![ShellEffect::Attach {
                shell_id: guid(1),
                session_id: next,
                client_session_id: None,
            }],
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(state.claim_unclaimed(node(), next).await.unwrap().len(), 1);
        engine.finish().await;
    }
}

#[tokio::test]
async fn an_expiry_claims_closes_and_deletes_the_rows_when_the_setting_is_on() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let (expired, other) = (Uuid::new_v4(), Uuid::new_v4());
        open(&state, who, &guid(1), expired).await;
        open(&state, who, &guid(2), other).await;
        let seen = Seen::default();
        let failing = CleanupOutcome::Failed("the target is gone".into());
        // the end of the session claimed the rows in its transaction
        let this = node();
        assert_eq!(state.claim_session(this, expired).await.unwrap(), 1);
        clean(
            &state,
            this,
            expired,
            CleanupTrigger::Expiry,
            &policy(false, true),
            &seen,
            &failing,
        )
        .await;
        assert_eq!(*seen.closed.lock().unwrap(), [guid(1)], "{}", engine.name);
        // a shell that could not be closed keeps its row for another try
        assert_eq!(rows_left(&engine.db, who).await, 2);
        assert_eq!(seen.reported.load(Ordering::SeqCst), 0);
        assert_eq!(access(&state, who, &guid(2)).await, Ownership::Owner);
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_claim_that_was_never_finished_is_reclaimed_once_after_the_cutoff() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let session = Uuid::new_v4();
        open(&state, who, &guid(1), session).await;
        // a node claims and dies before it deletes the row
        let dead = node();
        let claimed = state.claim_unclaimed(dead, session).await.unwrap();
        assert_eq!(claimed.len(), 1);
        let shell = &claimed[0];
        // a claimed row is nobody's
        assert_eq!(access(&state, who, &guid(1)).await, Ownership::Unknown);
        // not before the cutoff
        let long_ago = OffsetDateTime::now_utc() - Duration::from_secs(120);
        let (first, second) = (node(), node());
        assert!(!state.reclaim(first, shell, dead, long_ago).await.unwrap());
        let cutoff = OffsetDateTime::now_utc() + Duration::from_secs(1);
        // the compare is on the node that made the claim
        assert!(!state.reclaim(first, shell, node(), cutoff).await.unwrap());
        assert!(state.reclaim(first, shell, dead, cutoff).await.unwrap());
        // the loser of the race does not reclaim it again
        assert!(!state.reclaim(second, shell, dead, cutoff).await.unwrap());
        // the old claimer finishing late does not delete the new claimer's row
        state.finish_cleanup(dead, shell).await.unwrap();
        assert_eq!(rows_left(&engine.db, who).await, 1, "{}", engine.name);
        state.finish_cleanup(first, shell).await.unwrap();
        assert_eq!(rows_left(&engine.db, who).await, 0);
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_crash_between_the_claim_and_the_cleanup_leaves_rows_that_are_reclaimed() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = Uuid::new_v4();
    open(&state, who, &guid(1), session).await;
    open(&state, who, &guid(2), session).await;
    // the end of the session claims the rows, then the node is gone
    let dead = node();
    assert_eq!(state.claim_session(dead, session).await.unwrap(), 2);
    // a cleanup by another node finds nothing unclaimed
    let seen = Seen::default();
    let survivor = node();
    clean(
        &state,
        survivor,
        session,
        CleanupTrigger::Kill,
        &policy(true, true),
        &seen,
        &OK,
    )
    .await;
    assert!(seen.closed.lock().unwrap().is_empty());
    assert_eq!(rows_left(&engine.db, who).await, 2);
    // the claims age out: the survivor takes them over and closes them
    let cutoff = OffsetDateTime::now_utc() + Duration::from_secs(1);
    for shell in state.claimed_by(dead, session).await.unwrap() {
        assert!(state.reclaim(survivor, &shell, dead, cutoff).await.unwrap());
    }
    let shells = state.claimed_by(survivor, session).await.unwrap();
    assert_eq!(shells.len(), 2);
    for shell in &shells {
        state.finish_cleanup(survivor, shell).await.unwrap();
    }
    assert_eq!(rows_left(&engine.db, who).await, 0);
}

#[tokio::test]
async fn a_shell_that_is_gone_on_the_target_counts_as_closed() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = Uuid::new_v4();
    open(&state, who, &guid(1), session).await;
    let seen = Seen::default();
    clean(
        &state,
        node(),
        session,
        CleanupTrigger::Kill,
        &policy(true, true),
        &seen,
        &CleanupOutcome::Ok { already_gone: true },
    )
    .await;
    assert_eq!(seen.reported.load(Ordering::SeqCst), 1);
    assert_eq!(rows_left(&engine.db, who).await, 0);
}

#[tokio::test]
async fn the_node_that_saw_a_command_start_signals_it_before_the_delete() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = Uuid::new_v4();
    open(&state, who, &guid(1), session).await;
    let command = |id: &str| ShellEffect::CommandStarted {
        shell_id: guid(1),
        command_id: id.into(),
    };
    state.enqueue(
        who,
        vec![
            command("C1"),
            command("C2"),
            ShellEffect::CommandEnded {
                shell_id: guid(1),
                command_id: "C1".into(),
            },
        ],
    );
    // the commands this node saw running come with the claimed row
    let claimed = state.claim_unclaimed(node(), session).await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].commands, ["C2"]);
}

#[tokio::test]
async fn letting_go_of_a_session_leaves_the_rows_that_are_claimed() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let session = Uuid::new_v4();
        open(&state, who, &guid(1), session).await;
        open(&state, who, &guid(2), session).await;
        let this = node();
        // one row was claimed by the end of the session
        let claimed = state.claim_unclaimed(this, session).await.unwrap();
        assert_eq!(claimed.len(), 2);
        open(&state, who, &guid(3), session).await;
        assert_eq!(state.release_session(session).await.unwrap(), 1);
        // the claimed ones keep their session, so that they are found again
        assert_eq!(
            state.claimed_by(this, session).await.unwrap().len(),
            2,
            "{}",
            engine.name
        );
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_row_that_another_session_took_over_is_not_claimed_for_the_old_one() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let (old, new) = (Uuid::new_v4(), Uuid::new_v4());
        open(&state, who, &guid(1), old).await;
        // the shell moves to a session that is open
        state.enqueue(
            who,
            vec![ShellEffect::Attach {
                shell_id: guid(1),
                session_id: new,
                client_session_id: None,
            }],
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(state.claim_unclaimed(node(), old).await.unwrap().is_empty());
        assert_eq!(access(&state, who, &guid(1)).await, Ownership::Owner);
        engine.finish().await;
    }
}

/// A killed session's rows are claimed before the wait for a slot, so that a sweeper that
/// finds the session ended and unclaimed does not take them for a lost node's.
#[tokio::test]
async fn a_kill_claims_its_rows_while_it_waits_for_a_slot() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let session = Uuid::new_v4();
        open(&state, who, &guid(1), session).await;
        let slots = Semaphore::new(0);
        let seen = Seen::default();
        let me = node();
        let on = policy(true, true);
        let seen_ref = &seen;
        let cleaning = clean_session_rows(
            &state,
            me,
            &slots,
            session,
            CleanupTrigger::Kill,
            &on,
            |shells, _| async move {
                seen_ref
                    .closed
                    .lock()
                    .unwrap()
                    .extend(shells.iter().map(|shell| shell.shell_id.clone()));
                vec![OK; shells.len()]
            },
            |_, _| {},
        );
        let watching = async {
            // no slot is free, and the row is taken already
            tokio::time::timeout(Duration::from_secs(20), async {
                while state.claimed_by(me, session).await.unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            assert!(seen.closed.lock().unwrap().is_empty());
            assert!(
                state
                    .claim_unclaimed(node(), session)
                    .await
                    .unwrap()
                    .is_empty()
            );
            slots.add_permits(1);
        };
        tokio::join!(cleaning, watching);
        assert_eq!(seen.closed.lock().unwrap().len(), 1, "{}", engine.name);
        assert_eq!(rows_left(&engine.db, who).await, 0, "{}", engine.name);
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_kill_that_cannot_close_a_shell_keeps_its_row_claimed_without_a_report() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let session = Uuid::new_v4();
        open(&state, who, &guid(1), session).await;
        let seen = Seen::default();
        clean(
            &state,
            node(),
            session,
            CleanupTrigger::Kill,
            &policy(true, true),
            &seen,
            &CleanupOutcome::Failed("refused".into()),
        )
        .await;
        assert_eq!(seen.reported.load(Ordering::SeqCst), 0, "{}", engine.name);
        assert_eq!(rows_left(&engine.db, who).await, 1, "{}", engine.name);
        assert_eq!(access(&state, who, &guid(1)).await, Ownership::Unknown);
        engine.finish().await;
    }
}

// ---- targets whose account the user supplied ----

mod credential {
    use std::sync::Arc;

    use super::*;
    use crate::ephemeral::{CredentialKey, EphemeralSecret, WipeReason};
    use crate::lifecycle::tests::{CANARY, vault};
    use crate::lifecycle::{ActiveSessions, key_of};

    type Reported = Mutex<Vec<(String, &'static str, Option<String>)>>;

    fn subject_of(who: ShellOwner, session: Uuid) -> WinRmAuditSubject {
        WinRmAuditSubject {
            session_id: session,
            user_id: who.user,
            username: "alice".into(),
            target_id: who.target,
            target_name: "dc".into(),
        }
    }

    fn put(vault: &EphemeralVault, subject: &WinRmAuditSubject) -> Arc<CredentialCell> {
        vault
            .put(
                key_of(subject),
                "svc-admin".into(),
                EphemeralSecret::from_string(CANARY.to_owned()),
                Duration::from_secs(3600),
            )
            .unwrap()
            .cell
    }

    async fn cleanup<Close, Closing>(
        vault: &EphemeralVault,
        state: &DbState,
        subject: &WinRmAuditSubject,
        trigger: CleanupTrigger,
        hold: Duration,
        close: Close,
        reported: &Reported,
    ) -> Option<Arc<CredentialCell>>
    where
        Close: FnOnce(Vec<AttachedShell>, Instant, Option<CredentialLease>) -> Closing,
        Closing: Future<Output = Vec<CleanupOutcome>>,
    {
        let slots = Semaphore::new(MAX_PARALLEL_SESSIONS);
        clean_credential_session(
            vault,
            state,
            node(),
            &slots,
            subject,
            trigger,
            hold,
            close,
            |shell, outcome| {
                reported.lock().unwrap().push((
                    shell.shell_id.clone(),
                    outcome.name(),
                    outcome.detail(),
                ));
            },
        )
        .await
    }

    const LONG: Duration = Duration::from_secs(60);

    #[tokio::test]
    async fn the_cleanup_runs_with_the_secret_before_the_wipe() {
        for engine in engines().await {
            let state = DbState::new(engine.db.clone());
            let vault = Arc::new(vault().0);
            let who = owner();
            let session = Uuid::new_v4();
            let subject = subject_of(who, session);
            let cell = put(&vault, &subject);
            for n in 1..=2 {
                open(&state, who, &guid(n), session).await;
            }
            let reported = Reported::default();
            let during = Arc::new(Mutex::new(Vec::new()));
            let (seen, vault_in, cell_in, key) = (
                during.clone(),
                vault.clone(),
                cell.clone(),
                key_of(&subject),
            );
            // no setting is passed: the cleanup is on for these targets
            let returned = cleanup(
                &vault,
                &state,
                &subject,
                CleanupTrigger::Kill,
                LONG,
                |shells, _, lease| async move {
                    let lease = lease.unwrap();
                    // the last session leaving asks for the wipe while the cleanup is under way
                    vault_in.release_idle(&key, WipeReason::AdminKill);
                    seen.lock().unwrap().push((
                        shells.len(),
                        lease.with_secret(|s| s == CANARY),
                        cell_in.with_secret(|_| ()).is_some(),
                    ));
                    vec![OK; shells.len()]
                },
                &reported,
            )
            .await;
            assert!(Arc::ptr_eq(&returned.unwrap(), &cell));
            // readable by the lease and by nobody else while the wipe was asked for;
            // afterwards it is gone
            assert_eq!(
                during.lock().unwrap().as_slice(),
                [(2, Some(true), false)],
                "{}",
                engine.name
            );
            assert!(cell.with_secret(|_| ()).is_none());
            assert_eq!(cell.lease_count(), 0);
            assert_eq!(cell.wipe_reason(), Some(WipeReason::AdminKill));
            let reported = reported.lock().unwrap();
            assert_eq!(reported.len(), 2);
            assert!(reported.iter().all(|(_, outcome, _)| *outcome == "ok"));
            assert_eq!(rows_left(&engine.db, who).await, 0, "{}", engine.name);
            engine.finish().await;
        }
    }

    #[tokio::test]
    async fn every_ending_from_outside_cleans_up_without_the_settings() {
        let engine = &engines().await[0];
        let state = DbState::new(engine.db.clone());
        for trigger in [
            CleanupTrigger::Kill,
            CleanupTrigger::RecordingFailed,
            CleanupTrigger::AuditFailed,
            CleanupTrigger::NodeLost,
        ] {
            let (vault, _) = vault();
            let who = owner();
            let session = Uuid::new_v4();
            let subject = subject_of(who, session);
            put(&vault, &subject);
            open(&state, who, &guid(1), session).await;
            let closed = AtomicUsize::new(0);
            let closed = &closed;
            cleanup(
                &vault,
                &state,
                &subject,
                trigger,
                LONG,
                |shells, _, lease| async move {
                    assert!(lease.is_some());
                    closed.fetch_add(shells.len(), Ordering::SeqCst);
                    vec![OK; shells.len()]
                },
                &Reported::default(),
            )
            .await;
            assert_eq!(closed.load(Ordering::SeqCst), 1, "{trigger:?}");
            assert_eq!(rows_left(&engine.db, who).await, 0, "{trigger:?}");
        }
    }

    #[tokio::test]
    async fn the_end_of_an_idle_or_stopping_session_closes_what_the_end_claimed() {
        let engine = &engines().await[0];
        let state = DbState::new(engine.db.clone());
        for trigger in [CleanupTrigger::Expiry, CleanupTrigger::Shutdown] {
            let (vault, _) = vault();
            let who = owner();
            let session = Uuid::new_v4();
            let subject = subject_of(who, session);
            put(&vault, &subject);
            open(&state, who, &guid(1), session).await;
            // the transaction that ended the session claimed the row for this node
            let this = node();
            assert_eq!(state.claim_session(this, session).await.unwrap(), 1);
            let slots = Semaphore::new(MAX_PARALLEL_SESSIONS);
            let closed = AtomicUsize::new(0);
            let closed = &closed;
            clean_credential_session(
                &vault,
                &state,
                this,
                &slots,
                &subject,
                trigger,
                LONG,
                |shells, _, lease| async move {
                    assert!(lease.is_some());
                    closed.fetch_add(shells.len(), Ordering::SeqCst);
                    vec![OK; shells.len()]
                },
                |_, _| {},
            )
            .await;
            assert_eq!(closed.load(Ordering::SeqCst), 1, "{trigger:?}");
            assert_eq!(rows_left(&engine.db, who).await, 0, "{trigger:?}");
        }
    }

    #[tokio::test]
    async fn a_credential_that_is_gone_makes_the_shells_impossible_once_and_drops_them() {
        for engine in engines().await {
            let state = DbState::new(engine.db.clone());
            // no cell: its time to live ran out, or it was never supplied to this node
            let (vault, _) = vault();
            let who = owner();
            let session = Uuid::new_v4();
            let subject = subject_of(who, session);
            for n in 1..=3 {
                open(&state, who, &guid(n), session).await;
            }
            let reported = Reported::default();
            let returned = cleanup(
                &vault,
                &state,
                &subject,
                CleanupTrigger::Kill,
                LONG,
                |shells, _, lease| async move {
                    assert!(lease.is_none());
                    // nothing is asked of the target
                    vec![CleanupOutcome::Impossible; shells.len()]
                },
                &reported,
            )
            .await;
            assert!(returned.is_none());
            let reported = reported.lock().unwrap();
            assert_eq!(reported.len(), 3, "once per shell, {}", engine.name);
            for (_, outcome, detail) in reported.iter() {
                assert_eq!(*outcome, "impossible");
                assert_eq!(
                    detail.as_deref(),
                    Some("cleanup impossible: credential gone")
                );
            }
            assert_eq!(rows_left(&engine.db, who).await, 0, "{}", engine.name);
            engine.finish().await;
        }
    }

    #[tokio::test]
    async fn a_cleanup_that_runs_over_its_time_lets_go_of_the_credential() {
        let engine = &engines().await[0];
        let state = DbState::new(engine.db.clone());
        let (vault, _) = vault();
        let who = owner();
        let session = Uuid::new_v4();
        let subject = subject_of(who, session);
        let cell = put(&vault, &subject);
        open(&state, who, &guid(1), session).await;
        let reported = Reported::default();
        let returned = cleanup(
            &vault,
            &state,
            &subject,
            CleanupTrigger::Kill,
            Duration::from_millis(100),
            |_, _, lease| async move {
                let _held = lease;
                // a target that never answers
                std::future::pending().await
            },
            &reported,
        )
        .await;
        assert!(Arc::ptr_eq(&returned.unwrap(), &cell));
        assert_eq!(cell.lease_count(), 0, "the lease went with the cleanup");
        let report = crate::lifecycle::release_if_current(
            &vault,
            key_of(&subject),
            &cell,
            WipeReason::AdminKill,
        );
        assert!(report.is_some());
        assert!(cell.with_secret(|_| ()).is_none(), "wiped at once");
        // the shell stays claimed, and a sweeper reports it as impossible
        assert_eq!(rows_left(&engine.db, who).await, 1);
        assert!(reported.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn only_the_last_session_of_the_user_and_target_wipes_the_credential() {
        let (vault, _) = vault();
        let who = owner();
        let subject = subject_of(who, Uuid::new_v4());
        let cell = put(&vault, &subject);
        let active = ActiveSessions::default();
        let key: CredentialKey = key_of(&subject);
        let (first, second) = (active.register(key), active.register(key));
        finish_session(
            &vault,
            &subject,
            first,
            Some(cell.clone()),
            CleanupTrigger::Kill,
        );
        assert!(
            cell.with_secret(|_| ()).is_some(),
            "another session is open"
        );
        finish_session(
            &vault,
            &subject,
            second,
            Some(cell.clone()),
            CleanupTrigger::Kill,
        );
        assert!(cell.with_secret(|_| ()).is_none());
        assert_eq!(cell.wipe_reason(), Some(WipeReason::AdminKill));
        assert!(vault.get(&key).is_none());
    }

    #[test]
    fn the_wipe_reason_follows_the_way_the_session_ended() {
        for (trigger, reason) in [
            (CleanupTrigger::Kill, WipeReason::AdminKill),
            (CleanupTrigger::RecordingFailed, WipeReason::RecordingFailed),
            (CleanupTrigger::AuditFailed, WipeReason::AuditFailed),
            (CleanupTrigger::Expiry, WipeReason::SessionEnded),
            (CleanupTrigger::Shutdown, WipeReason::NodeStop),
            (CleanupTrigger::NodeLost, WipeReason::SessionEnded),
            (CleanupTrigger::LoginRevoked, WipeReason::SessionEnded),
        ] {
            assert_eq!(trigger.wipe_reason(), reason, "{trigger:?}");
        }
    }

    #[test]
    fn an_impossible_outcome_names_itself_and_is_never_retried() {
        assert_eq!(CleanupOutcome::Impossible.name(), "impossible");
        assert!(!CleanupOutcome::Impossible.counts_as_a_try());
    }
}
