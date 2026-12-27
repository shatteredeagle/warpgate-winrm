//! The relay over the database state: a `Create` ends opened with its row, or
//! refused with the row gone and the shell deleted on the target, whatever the
//! database, the client and the session do while the row is written.

use std::sync::Mutex;
use std::time::Duration;

use sea_orm::{ConnectionTrait, DatabaseConnection, EntityTrait, TransactionTrait};
use tokio_util::task::TaskTracker;
use warpgate_common::{TargetId, UserId};
use warpgate_db_entities::WinRmShell;

use super::*;
use crate::audit_port::RefusalReason;
use crate::audit_port::doubles::{CompensateDouble, DeleteCall};
use crate::server::relay::doubles::{
    AuditHarness, CompensateHarness, Mode, RecordDouble, Seen, Trace, locked, seen,
};
use crate::server::relay::{COMMIT_TASKS, HOLD_PERMITS, HoldPermits, RelayCtx, RelayLimits};
use crate::session_handle::{EndReason, SessionEnd};
use crate::shell_store::testing::Engine;
use crate::shell_store::{DbState, Timings};
use crate::state::{EndingToken, ShellAccess, ShellEffect, ShellOwner, StateFailed, StatePort};

const ID: &str = "11111111-2222-3333-4444-555555555555";

/// Short statement times: a blocked database is noticed in a moment.
fn timings() -> Timings {
    Timings {
        statement: Duration::from_secs(3),
        attempts: 1,
        backoff: Duration::from_millis(5),
        ..Timings::default()
    }
}

struct Rig<S> {
    ctx: Arc<RelayCtx<AuditHarness, RecordDouble, S, CompensateHarness>>,
    events: Arc<Mutex<Vec<Seen>>>,
    who: ShellOwner,
}

impl<S: StatePort + 'static> Rig<S> {
    fn new(state: S, who: ShellOwner) -> Self {
        let trace = Trace::default();
        let events: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let sink = events.clone();
        let ctx = RelayCtx {
            audit: AuditHarness {
                inner: Default::default(),
                trace: trace.clone(),
                gate: Mutex::new(Mode::Works),
                panics: Mutex::new(false),
            },
            record: RecordDouble {
                trace: trace.clone(),
                exchanges: Mutex::default(),
                mode: Mutex::new(Mode::Works),
            },
            state,
            compensate: CompensateHarness {
                inner: CompensateDouble::default(),
                trace: trace.clone(),
                delay: Mutex::new(None),
            },
            who,
            subject: super::super::doubles::subject(),
            events: Arc::new(move |event| locked(&sink).push(seen(&event))),
            permits: HoldPermits::new(HOLD_PERMITS),
            commit_slots: Arc::new(tokio::sync::Semaphore::new(COMMIT_TASKS)),
            session_end: SessionEnd::new(tokio_util::sync::CancellationToken::new()),
            session_tasks: TaskTracker::new(),
            runtime_tasks: TaskTracker::new(),
            limits: RelayLimits::default(),
        };
        Self {
            ctx: Arc::new(ctx),
            events,
            who,
        }
    }

    /// The target's answer to a `Create` is read; a PowerShell client chose
    /// the id, a command shell's is the target's.
    fn create(&self, powershell: bool) -> RelayBody {
        self.ctx.audit.inner.push_result(Ok(created(ID)));
        let source = target(CELLS[0], &[say(0.0, CREATE)], usize::MAX);
        let shell = powershell.then_some(ID);
        relay(
            self.ctx.clone(),
            source,
            TestLeg::new(CELLS[0]),
            create_request(shell, 180),
        )
        .unwrap()
    }

    fn events(&self) -> Vec<Seen> {
        locked(&self.events).clone()
    }

    fn deletes(&self) -> Vec<DeleteCall> {
        self.ctx.compensate.inner.calls()
    }

    async fn drain(&self) {
        self.ctx.session_tasks.close();
        self.ctx.runtime_tasks.close();
        self.ctx.session_tasks.wait().await;
        self.ctx.runtime_tasks.wait().await;
    }

    fn refusals(&self) -> Vec<RefusalReason> {
        self.ctx.audit.refusals().iter().map(|r| r.why).collect()
    }
}

fn cleanup(trigger: &'static str) -> Seen {
    Seen::Cleanup {
        shell_id: ID.into(),
        trigger,
        outcome: "ok",
    }
}

fn who() -> ShellOwner {
    ShellOwner {
        user: UserId(uuid::Uuid::new_v4()),
        target: TargetId(uuid::Uuid::new_v4()),
    }
}

async fn has_row(db: &DatabaseConnection, who: ShellOwner) -> bool {
    WinRmShell::Entity::find_by_id((who.user, who.target, ID.to_owned()))
        .one(db)
        .await
        .unwrap()
        .is_some()
}

fn target_delete() -> DeleteCall {
    DeleteCall {
        shell_id: ID.into(),
        resource_uri: Some(PS_URI.into()),
        client_session_id: Some("uuid:client".into()),
    }
}

/// The two ends a `Create` may have: opened with its row and its event, or refused
/// with its row gone and the target's shell deleted.
async fn assert_one_end<S: StatePort + 'static>(
    rig: &Rig<S>,
    db: &DatabaseConnection,
    opened: bool,
) {
    rig.drain().await;
    let events = rig.events();
    let row = has_row(db, rig.who).await;
    if opened {
        assert!(events.contains(&Seen::Opened(ID.into())), "{events:?}");
        assert!(row, "an opened shell has its row");
        assert!(rig.refusals().is_empty());
    } else {
        assert!(!events.contains(&Seen::Opened(ID.into())), "{events:?}");
        assert!(!row, "a refused shell has no row");
        assert_eq!(rig.refusals(), vec![RefusalReason::State]);
        assert_eq!(rig.deletes(), vec![target_delete()]);
        assert!(events.contains(&cleanup("commit_failed")), "{events:?}");
    }
}

#[tokio::test]
async fn a_failed_write_aborts_the_answer_and_undoes_the_shell() {
    let engine = Engine::sqlite().await;
    let who = who();
    let state = DbState::with_timings(engine.db.clone(), timings());
    let rig = Rig::new(state.clone(), who);
    engine
        .db
        .execute_unprepared(
            "CREATE TRIGGER no_inserts BEFORE INSERT ON winrm_shells \
             BEGIN SELECT RAISE(ABORT, 'database is read only'); END",
        )
        .await
        .unwrap();
    let mut body = rig.create(true);
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::State));
    assert!(frames.is_empty());
    assert_one_end(&rig, &engine.db, false).await;
    assert_eq!(state.queued(), 0);
    engine.finish().await;
}

#[tokio::test]
async fn a_stalled_database_refuses_the_create_and_the_row_goes_when_it_answers() {
    let engine = Engine::sqlite().await;
    let who = who();
    let state = DbState::with_timings(
        engine.db.clone(),
        Timings {
            statement: Duration::from_millis(100),
            ..timings()
        },
    );
    let rig = Rig::new(state, who);
    let held = engine.db.begin().await.unwrap();
    let mut body = rig.create(false);
    let (_, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::State));
    // the compensation retries its statement until the database answers
    tokio::time::sleep(Duration::from_millis(300)).await;
    held.rollback().await.unwrap();
    assert_one_end(&rig, &engine.db, false).await;
    engine.finish().await;
}

#[tokio::test]
async fn a_powershell_shell_whose_client_left_during_the_write_is_deleted_on_the_target() {
    let engine = Engine::sqlite().await;
    let who = who();
    let state = DbState::with_timings(engine.db.clone(), timings());
    let rig = Rig::new(state.clone(), who);
    let held = engine.db.begin().await.unwrap();
    let mut body = rig.create(true);
    let waited = tokio::time::timeout(
        Duration::from_millis(300),
        futures::StreamExt::next(&mut body),
    )
    .await;
    assert!(waited.is_err(), "the answer waits for its row");
    drop(body);
    held.rollback().await.unwrap();
    rig.drain().await;
    while state.queued() > 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        rig.events(),
        vec![Seen::Opened(ID.into()), cleanup("client_gone")]
    );
    assert_eq!(rig.deletes(), vec![target_delete()]);
    assert!(!has_row(&engine.db, who).await);
    engine.finish().await;
}

#[tokio::test]
async fn a_command_shell_whose_client_left_during_the_write_is_deleted_on_the_target() {
    let engine = Engine::sqlite().await;
    let who = who();
    let state = DbState::with_timings(engine.db.clone(), timings());
    let rig = Rig::new(state.clone(), who);
    let held = engine.db.begin().await.unwrap();
    let mut body = rig.create(false);
    let waited = tokio::time::timeout(
        Duration::from_millis(300),
        futures::StreamExt::next(&mut body),
    )
    .await;
    assert!(waited.is_err());
    drop(body);
    held.rollback().await.unwrap();
    rig.drain().await;
    while state.queued() > 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        rig.events(),
        vec![Seen::Opened(ID.into()), cleanup("client_gone")]
    );
    assert_eq!(rig.deletes(), vec![target_delete()]);
    assert!(!has_row(&engine.db, who).await);
    engine.finish().await;
}

#[tokio::test]
async fn a_session_that_ends_during_the_write_leaves_neither_row_nor_shell() {
    let engine = Engine::sqlite().await;
    let who = who();
    let rig = Rig::new(DbState::with_timings(engine.db.clone(), timings()), who);
    let held = engine.db.begin().await.unwrap();
    let mut body = rig.create(true);
    let end = rig.ctx.session_end.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        end.end(EndReason::AdminKill);
        tokio::time::sleep(Duration::from_millis(200)).await;
        held.rollback().await.unwrap();
    });
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::SessionEnded));
    assert!(frames.is_empty());
    rig.drain().await;
    assert!(!has_row(&engine.db, who).await);
    assert_eq!(rig.deletes(), vec![target_delete()]);
    assert!(!rig.events().contains(&Seen::Opened(ID.into())));
    engine.finish().await;
}

/// The state that says "failed" for a `Register` that it did write: the
/// acknowledgement was lost, or the write finished after the deadline.
struct LateRegister(DbState);

impl StatePort for LateRegister {
    async fn prepare(
        &self,
        who: ShellOwner,
        shell_id: Option<&str>,
    ) -> Result<ShellAccess, StateFailed> {
        self.0.prepare(who, shell_id).await
    }

    fn enqueue(&self, who: ShellOwner, effects: Vec<ShellEffect>) {
        self.0.enqueue(who, effects);
    }

    async fn persist(&self, who: ShellOwner, effects: Vec<ShellEffect>) -> Result<(), StateFailed> {
        let registers = effects
            .iter()
            .any(|effect| matches!(effect, ShellEffect::Register { .. }));
        self.0.persist(who, effects).await?;
        if registers {
            return Err(StateFailed);
        }
        Ok(())
    }

    fn ending(&self, who: ShellOwner, shell_id: &str) -> EndingToken {
        self.0.ending(who, shell_id)
    }

    async fn remove(&self, who: ShellOwner, shell_id: &str) -> Result<(), StateFailed> {
        self.0.remove(who, shell_id).await
    }
}

#[tokio::test]
async fn a_register_that_committed_after_all_is_removed_by_the_compensation() {
    let engine = Engine::sqlite().await;
    let who = who();
    let rig = Rig::new(
        LateRegister(DbState::with_timings(engine.db.clone(), timings())),
        who,
    );
    let mut body = rig.create(true);
    let (_, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::State));
    assert_one_end(&rig, &engine.db, false).await;
    engine.finish().await;
}

#[tokio::test]
async fn failing_attaches_do_not_fail_a_create() {
    let engine = Engine::sqlite().await;
    let who = who();
    let state = DbState::with_timings(
        engine.db.clone(),
        Timings {
            attempts: 3,
            ..timings()
        },
    );
    let rig = Rig::new(state.clone(), who);
    // an earlier shell of the user, whose Attach effects the database refuses
    state
        .persist(
            who,
            vec![ShellEffect::Register {
                shell_id: "99999999-2222-3333-4444-555555555555".into(),
                resource_uri: None,
                client_session_id: None,
                session: None,
            }],
        )
        .await
        .unwrap();
    engine
        .db
        .execute_unprepared(
            "CREATE TRIGGER no_updates BEFORE UPDATE ON winrm_shells \
             BEGIN SELECT RAISE(ABORT, 'database is read only'); END",
        )
        .await
        .unwrap();
    for n in 0..100u128 {
        state.enqueue(
            who,
            vec![ShellEffect::Attach {
                shell_id: "99999999-2222-3333-4444-555555555555".into(),
                session_id: uuid::Uuid::from_u128(n + 1),
                client_session_id: None,
            }],
        );
    }
    assert!(state.queued() > 0);
    let mut body = rig.create(true);
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, None);
    assert_eq!(joined(CELLS[0], &frames), CREATE);
    assert_one_end(&rig, &engine.db, true).await;
    engine
        .db
        .execute_unprepared("DROP TRIGGER no_updates")
        .await
        .unwrap();
    engine.finish().await;
}
