//! The commit phase: a `Create` is never abandoned, whichever way the client,
//! the session, the database and the deadline go.

use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;

use super::*;
use crate::audit_port::RefusalReason;
use crate::audit_port::doubles::DeleteCall;
use crate::server::relay::doubles::{Mode, Seen, locked};
use crate::server::relay::source::scripted::Step;
use crate::session_handle::EndReason;
use crate::state::ShellEffect;

/// Plans a PowerShell `Create` answer ("S1", the id the client chose) on a plain
/// client and a TLS target, after `after` seconds.
fn create_answer(rig: &Rig, after: f64) -> (RelayBody, Instant) {
    rig.ctx.audit.inner.push_result(Ok(created("S1")));
    let source = target(CELLS[0], &[say(after, CREATE)], usize::MAX);
    let began = Instant::now();
    (
        start(rig, CELLS[0], source, create_request(Some("S1"), 180)),
        began,
    )
}

/// The same for a `cmd` shell, whose id the target chose.
fn cmd_create_answer(rig: &Rig, after: f64, ot: u64) -> RelayBody {
    rig.ctx.audit.inner.push_result(Ok(created("S1")));
    let source = target(CELLS[0], &[say(after, CREATE)], usize::MAX);
    start(rig, CELLS[0], source, create_request(None, ot))
}

fn refused_why(rig: &Rig) -> Vec<RefusalReason> {
    rig.ctx.audit.refusals().iter().map(|r| r.why).collect()
}

fn target_deletes(rig: &Rig) -> Vec<DeleteCall> {
    rig.ctx.compensate.inner.calls()
}

fn cleanup(shell: &str, trigger: &'static str, outcome: &'static str) -> Seen {
    Seen::Cleanup {
        shell_id: shell.into(),
        trigger,
        outcome,
    }
}

/// The two ends a `Create` may have, and no third: opened with its event, or
/// refused with its row gone and the target's shell deleted.
fn assert_one_terminal_outcome(rig: &Rig) {
    let events = rig.events();
    let opened = events.contains(&Seen::Opened("S1".into()));
    let refused = !refused_why(rig).is_empty();
    let cleaned = events.iter().any(|e| matches!(e, Seen::Cleanup { .. }));
    let deleted_on_target = !target_deletes(rig).is_empty();
    let row_gone = rig.ctx.state.deleted("S1") || !rig.ctx.state.registered();
    assert!(
        (opened && !refused && !cleaned) || (refused && cleaned && deleted_on_target && row_gone),
        "neither opened nor compensated: events {events:?}, refusals {:?}, trace {:?}",
        refused_why(rig),
        rig.trace.all()
    );
    assert!(
        locked(&rig.ctx.state.marked).is_empty(),
        "the marker of the id is released at the end"
    );
}

/// C. The database stalls: `persist(Register)` is bounded by `PERSIST_BOUND`.
#[tokio::test(start_paused = true)]
async fn a_stalled_database_refuses_the_create_and_undoes_the_shell() {
    let rig = Rig::new();
    *locked(&rig.ctx.state.register_mode) = Mode::Hangs;
    *locked(&rig.ctx.compensate.delay) = Some(Duration::from_millis(200));
    let (mut body, began) = create_answer(&rig, 0.3);

    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::State));
    assert!(frames.is_empty());
    // 0.3 s for the answer, then PERSIST_BOUND
    assert!((secs(began) - 15.3).abs() < 0.01, "{}", secs(began));
    // the id is marked before the body is told to abort, and kept until the end
    assert!(rig.ctx.state.marks().contains("S1"));
    assert_eq!(refused_why(&rig), vec![RefusalReason::State]);

    rig.drain().await;
    assert_eq!(
        target_deletes(&rig),
        vec![DeleteCall {
            shell_id: "S1".into(),
            resource_uri: Some(PS_URI.into()),
            client_session_id: Some("uuid:client".into())
        }]
    );
    assert!(rig.ctx.state.deleted("S1"));
    assert_eq!(rig.events(), vec![cleanup("S1", "commit_failed", "ok")]);
    assert_one_terminal_outcome(&rig);
    // the order the design promises: the marker comes first, the delete last
    let at = |what: &str| rig.trace.position(what).unwrap();
    assert!(at("ending S1") < at("target delete S1"));
    rig.assert_conserved();
}

#[tokio::test(start_paused = true)]
async fn a_database_that_answers_in_time_opens_the_shell_and_releases_the_answer() {
    let rig = Rig::new();
    let (mode, gate) = Mode::held();
    *locked(&rig.ctx.state.register_mode) = mode;
    let (mut body, began) = create_answer(&rig, 0.3);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(14_900)).await;
        gate.notify_one();
    });
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, None);
    assert_eq!(joined(CELLS[0], &frames), CREATE);
    assert!((secs(began) - 14.9).abs() < 0.01, "{}", secs(began));
    assert_eq!(rig.events(), vec![Seen::Opened("S1".into())]);
    assert!(target_deletes(&rig).is_empty());
    rig.drain().await;
    assert_one_terminal_outcome(&rig);
    rig.assert_conserved();
}

/// D. The client goes away while the state is stored; the commit goes on.
#[tokio::test(start_paused = true)]
async fn a_cmd_create_whose_client_is_gone_is_deleted_on_the_target_at_once() {
    let rig = Rig::new();
    let (mode, gate) = Mode::held();
    *locked(&rig.ctx.state.register_mode) = mode;
    let mut body = cmd_create_answer(&rig, 1.0, 20);
    // the client closes at 5 s, the database answers at 8 s
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(8)).await;
        gate.notify_one();
    });
    let waited =
        tokio::time::timeout(Duration::from_secs(5), futures::StreamExt::next(&mut body)).await;
    assert!(waited.is_err());
    drop(body);

    rig.drain().await;
    // the commit finished by itself: the shell was opened, found its client gone
    // and was deleted
    assert_eq!(
        rig.events(),
        vec![
            Seen::Opened("S1".into()),
            cleanup("S1", "client_gone", "ok")
        ]
    );
    assert_eq!(target_deletes(&rig).len(), 1);
    assert!(rig.ctx.state.deleted("S1"));
    assert!(refused_why(&rig).is_empty());
    assert_eq!(rig.ctx.audit.missings(), 0, "the commit owns the answer");
    rig.assert_conserved();
}

/// An aborted answer: the commit finished and the client's connection was reset before it
/// could be given the answer. The shell the client chose the id of is deleted as well.
#[tokio::test(start_paused = true)]
async fn a_powershell_create_whose_answer_was_aborted_is_deleted_on_the_target() {
    let rig = Rig::new();
    let (mode, gate) = Mode::held();
    *locked(&rig.ctx.state.register_mode) = mode;
    let (body, _) = create_answer(&rig, 1.0);
    let mut body = body;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(8)).await;
        gate.notify_one();
    });
    let waited =
        tokio::time::timeout(Duration::from_secs(5), futures::StreamExt::next(&mut body)).await;
    assert!(waited.is_err());
    drop(body);
    rig.drain().await;
    assert_eq!(
        rig.events(),
        vec![
            Seen::Opened("S1".into()),
            cleanup("S1", "client_gone", "ok")
        ]
    );
    assert_eq!(target_deletes(&rig).len(), 1);
    assert!(rig.ctx.state.deleted("S1"));
    rig.assert_conserved();
}

#[tokio::test(start_paused = true)]
async fn a_client_that_leaves_while_the_state_never_answers_gets_the_same_compensation() {
    let rig = Rig::new();
    *locked(&rig.ctx.state.register_mode) = Mode::Hangs;
    let mut body = cmd_create_answer(&rig, 1.0, 20);
    let waited =
        tokio::time::timeout(Duration::from_secs(5), futures::StreamExt::next(&mut body)).await;
    assert!(waited.is_err());
    drop(body);
    rig.drain().await;
    assert_eq!(refused_why(&rig), vec![RefusalReason::State]);
    assert_eq!(rig.events(), vec![cleanup("S1", "commit_failed", "ok")]);
    assert_one_terminal_outcome(&rig);
    rig.assert_conserved();
}

/// E. The session ends while the recording is slow.
#[tokio::test(start_paused = true)]
async fn a_kill_during_the_audit_of_a_create_is_seen_when_the_audit_ends() {
    let rig = Rig::new();
    let (mode, gate) = Mode::held();
    *locked(&rig.ctx.audit.gate) = mode;
    let (mut body, _) = create_answer(&rig, 1.0);
    let end = rig.ctx.session_end.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        end.end(EndReason::AdminKill);
        tokio::time::sleep(Duration::from_secs(1)).await;
        gate.notify_one();
    });
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::SessionEnded));
    assert!(frames.is_empty());
    rig.drain().await;
    // the audit ran to its end and nothing was recorded or stored after it
    assert_eq!(rig.ctx.audit.audits(), 1);
    assert_eq!(rig.trace.count("record start"), 0);
    assert!(!rig.ctx.state.registered());
    assert_eq!(rig.events(), vec![cleanup("S1", "commit_failed", "ok")]);
    assert_one_terminal_outcome(&rig);
    rig.assert_conserved();
}

#[tokio::test(start_paused = true)]
async fn a_kill_during_the_recording_of_a_create_compensates_it() {
    let rig = Rig::new();
    let (mode, gate) = Mode::held();
    *locked(&rig.ctx.record.mode) = mode;
    let (mut body, _) = create_answer(&rig, 1.0);
    let end = rig.ctx.session_end.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        end.end(EndReason::AdminKill);
        tokio::time::sleep(Duration::from_secs(1)).await;
        gate.notify_one();
    });
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::SessionEnded));
    assert!(frames.is_empty());
    rig.drain().await;
    // the recording returned after the kill: the flag is read before the state
    assert!(!rig.ctx.state.registered() || rig.ctx.state.deleted("S1"));
    assert_eq!(
        rig.trace.count("persist register"),
        0,
        "the state step was skipped"
    );
    assert!(!rig.events().contains(&Seen::Opened("S1".into())));
    assert_eq!(refused_why(&rig), vec![RefusalReason::State]);
    assert_eq!(rig.events(), vec![cleanup("S1", "commit_failed", "ok")]);
    assert_one_terminal_outcome(&rig);
    rig.assert_conserved();
}

#[tokio::test(start_paused = true)]
async fn a_kill_during_the_state_step_of_a_create_removes_the_row_and_the_shell() {
    let rig = Rig::new();
    let (mode, gate) = Mode::held();
    *locked(&rig.ctx.state.register_mode) = mode;
    let (mut body, _) = create_answer(&rig, 1.0);
    let end = rig.ctx.session_end.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        end.end(EndReason::AdminKill);
        tokio::time::sleep(Duration::from_millis(500)).await;
        gate.notify_one();
    });
    let (_, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::SessionEnded));
    rig.drain().await;
    // the row was stored and then removed; no `ShellOpened` after the flag was read
    assert!(rig.ctx.state.registered() && rig.ctx.state.deleted("S1"));
    assert_eq!(rig.events(), vec![cleanup("S1", "commit_failed", "ok")]);
    assert_one_terminal_outcome(&rig);
    rig.assert_conserved();
}

#[tokio::test(start_paused = true)]
async fn a_kill_after_the_commit_leaves_an_opened_shell_to_the_cleaner() {
    let rig = Rig::new();
    let (mut body, _) = create_answer(&rig, 1.0);
    let end = rig.ctx.session_end.clone();
    // the commit finishes at once; the kill comes later
    let (frames, error) = collect(&mut body).await;
    end.end(EndReason::AdminKill);
    assert_eq!(error, None);
    assert_eq!(joined(CELLS[0], &frames), CREATE);
    rig.drain().await;
    assert_eq!(rig.events(), vec![Seen::Opened("S1".into())]);
    assert_one_terminal_outcome(&rig);
}

#[tokio::test(start_paused = true)]
async fn a_kill_when_the_shell_opens_is_compensated_at_the_last_check() {
    let rig = Rig::new();
    let end = rig.ctx.session_end.clone();
    *locked(&rig.on_event) = Some(Box::new(move |seen| {
        if matches!(seen, Seen::Opened(_)) {
            end.end(EndReason::AdminKill);
        }
    }));
    let (mut body, _) = create_answer(&rig, 0.0);
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::SessionEnded));
    assert!(frames.is_empty());
    rig.drain().await;
    assert_eq!(
        rig.events(),
        vec![
            Seen::Opened("S1".into()),
            cleanup("S1", "commit_failed", "ok")
        ]
    );
    assert!(rig.ctx.state.deleted("S1"));
    assert_one_terminal_outcome(&rig);
    rig.assert_conserved();
}

/// The race: the store acknowledging and the session ending, in both orders.
#[tokio::test(start_paused = true)]
async fn the_store_and_the_kill_race_to_one_terminal_outcome_in_both_orders() {
    for kill_first in [true, false] {
        for gap_ms in [0u64, 1, 50] {
            let rig = Rig::new();
            let (mode, gate) = Mode::held();
            *locked(&rig.ctx.state.register_mode) = mode;
            let (mut body, _) = create_answer(&rig, 1.0);
            let end = rig.ctx.session_end.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if kill_first {
                    end.end(EndReason::AdminKill);
                    tokio::time::sleep(Duration::from_millis(gap_ms)).await;
                    gate.notify_one();
                } else {
                    gate.notify_one();
                    tokio::time::sleep(Duration::from_millis(gap_ms)).await;
                    end.end(EndReason::AdminKill);
                }
            });
            let _ = collect(&mut body).await;
            rig.drain().await;
            assert_one_terminal_outcome(&rig);
            rig.assert_conserved();
        }
    }
}

/// A recording failure of a `Create` answer ends the session, and the shell is
/// still undone.
#[tokio::test(start_paused = true)]
async fn a_recording_failure_ends_the_session_and_still_deletes_the_created_shell() {
    let rig = Rig::new();
    *locked(&rig.ctx.record.mode) = Mode::Fails;
    let (mut body, _) = create_answer(&rig, 0.0);
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::Recording));
    assert!(frames.is_empty());
    assert_eq!(
        rig.ctx.session_end.reason(),
        Some(EndReason::RecordingFailed)
    );
    assert_eq!(refused_why(&rig), vec![RefusalReason::Recording]);
    rig.drain().await;
    assert_eq!(target_deletes(&rig).len(), 1);
    assert_eq!(
        rig.events(),
        vec![Seen::RecordingFailed, cleanup("S1", "commit_failed", "ok")],
        "the failure has its own audit event, the created shell is undone as before"
    );
    assert_one_terminal_outcome(&rig);
    rig.assert_conserved();
}

/// The compensation belongs to the runtime: the end of the session, and a task
/// tracker of the session that is already closed and waited for, do not cut it.
#[tokio::test(start_paused = true)]
async fn the_compensation_outlives_the_session_and_ends_within_its_deadline() {
    let rig = Rig::new();
    *locked(&rig.ctx.state.register_mode) = Mode::Fails;
    // the target never answers the Delete
    *locked(&rig.ctx.compensate.delay) = Some(Duration::from_secs(3600));
    let (mut body, _) = create_answer(&rig, 0.0);
    let (_, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::State));
    rig.ctx.session_end.end(EndReason::AdminKill);
    // the session's tasks are done and gone; the runtime's is still working
    rig.ctx.session_tasks.close();
    rig.ctx.session_tasks.wait().await;
    assert!(!rig.ctx.runtime_tasks.is_empty());
    let began = Instant::now();
    rig.ctx.runtime_tasks.close();
    rig.ctx.runtime_tasks.wait().await;
    assert!(
        (secs(began) - 15.0).abs() < 0.5,
        "COMPENSATE_DEADLINE: {}",
        secs(began)
    );
    assert_eq!(
        rig.events(),
        vec![cleanup("S1", "commit_failed", "timeout")]
    );
    assert!(rig.ctx.state.deleted("S1"));
    rig.assert_conserved();
}

/// A shell id that is being undone cannot be created again until it is done.
#[tokio::test(start_paused = true)]
async fn the_id_stays_marked_for_as_long_as_the_compensation_runs() {
    let rig = Rig::new();
    *locked(&rig.ctx.state.register_mode) = Mode::Fails;
    *locked(&rig.ctx.compensate.delay) = Some(Duration::from_secs(10));
    let (mut body, _) = create_answer(&rig, 0.0);
    let _ = collect(&mut body).await;
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            rig.ctx.state.marks().contains("S1"),
            "marked while the Delete is out"
        );
    }
    rig.drain().await;
    assert!(rig.ctx.state.marks().is_empty());
}

/// F. The recording stalls: the session ends, and a repeat is a first answer.
#[tokio::test(start_paused = true)]
async fn a_recording_that_stalls_past_the_deadline_ends_the_session() {
    let rig = Rig::new();
    *locked(&rig.ctx.record.mode) = Mode::Hangs;
    let source = target(CELLS[0], &[say(0.3, CREATE)], usize::MAX);
    let began = Instant::now();
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 180),
    );
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::Recording));
    assert!(frames.is_empty());
    assert!((secs(began) - 30.3).abs() < 0.01, "{}", secs(began));
    assert_eq!(
        rig.ctx.session_end.reason(),
        Some(EndReason::RecordingFailed)
    );
    assert_eq!(refused_why(&rig), vec![RefusalReason::Recording]);
    // the answer reached the audit and the shell state is untouched by a Receive
    assert_eq!(rig.ctx.audit.audits(), 1);
    rig.drain().await;
    rig.assert_conserved();

    // the client repeats the Receive: in a new session it is a first answer
    let rig = Rig::new();
    let source = target(CELLS[0], &[say(0.0, CREATE)], usize::MAX);
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 180),
    );
    let (frames, error) = collect(&mut body).await;
    assert_eq!((error, joined(CELLS[0], &frames)), (None, CREATE.to_vec()));
    assert_eq!(rig.ctx.audit.audits(), 1);
    assert_eq!(rig.ctx.record.exchanges().len(), 1);
}

/// (b) The observer is not free until the deadline: nothing was fed, and a
/// `Create` is undone from the shell id the request named.
#[tokio::test(start_paused = true)]
async fn a_lock_wait_that_expires_refuses_the_answer_and_undoes_a_named_create() {
    let rig = Rig::new();
    rig.ctx
        .audit
        .inner
        .push_result(Err(crate::audit_port::AuditFailure::LockTimeout(None)));
    let (mut body, _) = {
        let source = target(CELLS[0], &[say(0.0, CREATE)], usize::MAX);
        (
            start(&rig, CELLS[0], source, create_request(Some("S1"), 180)),
            (),
        )
    };
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::LockTimeout));
    assert!(frames.is_empty());
    assert!(!rig.ctx.session_end.is_ended(), "the session goes on");
    assert_eq!(refused_why(&rig), vec![RefusalReason::State]);
    rig.drain().await;
    assert_eq!(rig.events(), vec![cleanup("S1", "commit_failed", "ok")]);
    assert_eq!(target_deletes(&rig).len(), 1);
    rig.assert_conserved();
}

/// (c) A slow audit is never timed out; the steps after it keep their floor.
#[tokio::test(start_paused = true)]
async fn an_audit_that_runs_for_longer_than_the_deadline_is_waited_for() {
    let rig = Rig::new();
    let (mode, audit_gate) = Mode::held();
    *locked(&rig.ctx.audit.gate) = mode;
    let (record_mode, record_gate) = Mode::held();
    *locked(&rig.ctx.record.mode) = record_mode;
    let source = target(CELLS[0], &[say(0.0, CREATE)], usize::MAX);
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 600),
    );
    let began = Instant::now();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(100)).await;
        audit_gate.notify_one();
        // the recording takes 4.9 s: inside the floor of 5 s
        tokio::time::sleep(Duration::from_millis(4900)).await;
        record_gate.notify_one();
    });
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, None, "the audit was not cut by the commit deadline");
    assert_eq!(joined(CELLS[0], &frames), CREATE);
    assert!((secs(began) - 104.9).abs() < 0.01);
    assert!(!rig.ctx.session_end.is_ended());

    // 5.1 s of recording after a slow audit is a recording failure
    let rig = Rig::new();
    let (mode, audit_gate) = Mode::held();
    *locked(&rig.ctx.audit.gate) = mode;
    let (record_mode, record_gate) = Mode::held();
    *locked(&rig.ctx.record.mode) = record_mode;
    let source = target(CELLS[0], &[say(0.0, CREATE)], usize::MAX);
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 600),
    );
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(100)).await;
        audit_gate.notify_one();
        tokio::time::sleep(Duration::from_millis(5100)).await;
        record_gate.notify_one();
    });
    let (_, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::Recording));
    assert_eq!(
        rig.ctx.session_end.reason(),
        Some(EndReason::RecordingFailed)
    );
}

/// (i) 129 answers committing at once: the 129th waits for a slot.
#[tokio::test(start_paused = true)]
async fn a_session_has_128_commit_slots_and_the_next_answer_waits() {
    let rig = Rig::new();
    let (mode, gate) = Mode::held();
    *locked(&rig.ctx.audit.gate) = mode;
    let mut tasks = Vec::new();
    for _ in 0..129 {
        let source = target(CELLS[0], &[say(0.0, FAULT)], usize::MAX);
        let mut body = start(
            &rig,
            CELLS[0],
            source,
            request(info(RECEIVE_ACTION, Some("S")), 900),
        );
        tasks.push(tokio::spawn(async move { collect(&mut body).await }));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(rig.trace.count("audit start"), 128);
    assert_eq!(rig.ctx.commit_slots.available_permits(), 0);
    // let them all through
    for _ in 0..300 {
        gate.notify_one();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for task in tasks {
        let (frames, error) = task.await.unwrap();
        assert_eq!((frames.len(), error), (1, None));
    }
    assert_eq!(rig.trace.count("audit start"), 129);
    rig.drain().await;
    rig.assert_conserved();
}

#[tokio::test(start_paused = true)]
async fn a_commit_that_panics_leaves_no_permit_or_slot_behind_and_aborts_the_body() {
    let rig = Rig::new();
    *locked(&rig.ctx.audit.panics) = true;
    let source = target(CELLS[0], &[say(0.0, LARGE)], 16 * 1024);
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 180),
    );
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::CommitLost));
    assert!(
        frames.is_empty(),
        "nothing of an unaudited answer is released"
    );
    rig.drain().await;
    // the loss is refused and recorded, as the commit task would have done
    assert_eq!(refused_why(&rig), vec![RefusalReason::State]);
    assert_eq!(rig.ctx.record.exchanges().len(), 1);
    rig.assert_conserved();
}

#[tokio::test(start_paused = true)]
async fn a_create_whose_commit_panics_is_deleted_when_the_client_named_the_shell() {
    let rig = Rig::new();
    *locked(&rig.ctx.audit.panics) = true;
    let source = target(CELLS[0], &[say(0.0, CREATE)], usize::MAX);
    let mut body = start(&rig, CELLS[0], source, create_request(Some("S1"), 180));
    let (_, error) = collect(&mut body).await;
    assert_eq!(error, Some(RelayError::CommitLost));
    rig.drain().await;
    assert_eq!(target_deletes(&rig).len(), 1);
    assert_eq!(rig.events(), vec![cleanup("S1", "commit_failed", "ok")]);
    rig.assert_conserved();
}

/// The client leaves while the answer to a `Create` is still being read. Nobody can name the
/// shell the target made, whichever kind it is: the session reads the answer to its end, audits
/// and records it, and deletes the shell without storing a row.
#[tokio::test(start_paused = true)]
async fn a_create_whose_client_left_during_the_hold_is_deleted_for_both_kinds() {
    for shell in [Some("S1"), None] {
        let rig = Rig::new();
        rig.ctx.audit.inner.push_result(Ok(created("S1")));
        let source = target(CELLS[0], &[say(1.0, CREATE)], usize::MAX);
        let mut body = start(&rig, CELLS[0], source, create_request(shell, 180));
        let waited = tokio::time::timeout(
            Duration::from_millis(500),
            futures::StreamExt::next(&mut body),
        )
        .await;
        assert!(waited.is_err(), "the answer has not arrived yet");
        drop(body);

        rig.drain().await;
        assert_eq!(
            rig.ctx.audit.audits(),
            1,
            "{shell:?}: the answer is audited"
        );
        assert_eq!(rig.ctx.record.exchanges().len(), 1, "{shell:?}");
        assert_eq!(
            rig.events(),
            vec![cleanup("S1", "client_gone", "ok")],
            "{shell:?}"
        );
        assert_eq!(target_deletes(&rig).len(), 1, "{shell:?}");
        assert!(!rig.ctx.state.registered(), "{shell:?}: no row was stored");
        assert_eq!(rig.ctx.audit.missings(), 0, "{shell:?}");
        rig.assert_conserved();
    }
}

#[tokio::test(start_paused = true)]
async fn a_create_whose_client_left_and_whose_answer_fails_is_deleted_when_the_id_is_known() {
    let rig = Rig::new();
    let source = TestSource::Scripted(Scripted::new(vec![
        Step::Item(
            Duration::from_secs(1),
            UpstreamItem::Data(Bytes::from_static(b"<partial")),
        ),
        Step::Fail(Duration::from_secs(1)),
    ]));
    let mut body = start(&rig, CELLS[0], source, create_request(Some("S1"), 180));
    let waited = tokio::time::timeout(
        Duration::from_millis(500),
        futures::StreamExt::next(&mut body),
    )
    .await;
    assert!(waited.is_err());
    drop(body);
    rig.drain().await;
    assert_eq!(refused_why(&rig), vec![RefusalReason::Upstream]);
    assert_eq!(target_deletes(&rig).len(), 1);
    rig.assert_conserved();
}

#[tokio::test(start_paused = true)]
async fn the_effects_of_an_answer_are_stored_in_order_after_the_recording() {
    let rig = Rig::new();
    rig.ctx.audit.inner.push_result(Ok(Audited {
        effects: vec![
            ShellEffect::CommandEnded {
                shell_id: "S".into(),
                command_id: "C".into(),
            },
            ShellEffect::Delete {
                shell_id: "S".into(),
            },
        ],
        after_state: Vec::new(),
        exchange_meta: ExchangeMeta::default(),
        shell_kind: None,
    }));
    let source = target(CELLS[0], &[say(0.0, FAULT)], usize::MAX);
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 180),
    );
    let (_, error) = collect(&mut body).await;
    assert_eq!(error, None);
    assert_eq!(rig.ctx.state.persisted().len(), 1);
    assert!(matches!(
        rig.ctx.state.persisted()[0].as_slice(),
        [ShellEffect::CommandEnded { .. }, ShellEffect::Delete { .. }]
    ));
    assert!(rig.trace.position("record end").unwrap() < rig.trace.position("persist").unwrap());
}

/// The session ends (a kill, a stop) while the answer to a `Create` is being read, with the
/// client still there. Whichever kind of shell it is, the answer is read on by the session,
/// which holds the only copy of a command shell's id, and the shell is deleted.
#[tokio::test(start_paused = true)]
async fn a_create_whose_session_ended_during_the_hold_is_deleted_for_both_kinds() {
    for shell in [Some("S1"), None] {
        let rig = Rig::new();
        rig.ctx.audit.inner.push_result(Ok(created("S1")));
        let source = target(CELLS[0], &[say(1.0, CREATE)], usize::MAX);
        let mut body = start(&rig, CELLS[0], source, create_request(shell, 180));
        let (collected, ()) = tokio::join!(collect(&mut body), async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            rig.ctx.session_end.end(EndReason::AdminKill);
        });
        assert_eq!(collected.1, Some(RelayError::SessionEnded), "{shell:?}");
        drop(body);
        rig.drain().await;
        assert_eq!(target_deletes(&rig).len(), 1, "{shell:?}");
        assert_eq!(
            rig.events(),
            vec![cleanup("S1", "commit_failed", "ok")],
            "{shell:?}"
        );
        assert!(!rig.ctx.state.registered(), "{shell:?}: no row was stored");
        rig.assert_conserved();
    }
}

/// The target cuts the answer to a `Create` while the client is still connected.
#[tokio::test(start_paused = true)]
async fn a_create_cut_mid_answer_with_the_client_present_is_deleted() {
    let rig = Rig::new();
    let source = TestSource::Scripted(Scripted::new(vec![
        Step::Item(
            Duration::from_secs(1),
            UpstreamItem::Data(Bytes::from_static(b"<partial")),
        ),
        Step::Fail(Duration::from_secs(1)),
    ]));
    let mut body = start(&rig, CELLS[0], source, create_request(Some("S1"), 180));
    let (_, error) = collect(&mut body).await;
    assert!(matches!(error, Some(RelayError::Upstream(_))));
    rig.drain().await;
    assert_eq!(target_deletes(&rig).len(), 1);
    rig.assert_conserved();
}

/// A success answer to a `Create` that cannot be read still made the shell the client named.
#[tokio::test(start_paused = true)]
async fn an_unreadable_answer_to_a_named_create_is_undone() {
    let rig = Rig::new();
    rig.ctx
        .audit
        .inner
        .push_result(Err(crate::audit_port::AuditFailure::Unparseable));
    let source = target(CELLS[0], &[say(0.0, CREATE)], usize::MAX);
    let mut body = start(&rig, CELLS[0], source, create_request(Some("S1"), 180));
    let (_, error) = collect(&mut body).await;
    assert!(error.is_some());
    rig.drain().await;
    assert_eq!(target_deletes(&rig).len(), 1);
    rig.assert_conserved();
}

/// The real shape of a PowerShell `Create` has no `ShellId` in its header: the relay is told
/// the id the body names, so that the shell can be undone when the answer is lost.
#[tokio::test(start_paused = true)]
async fn a_named_create_in_flight_when_the_session_ends_is_deleted_without_its_answer() {
    let rig = Rig::new();
    let source = TestSource::Scripted(Scripted::new(vec![Step::Fail(Duration::from_secs(1))]));
    let mut request = create_request(Some("S1"), 180);
    assert!(request.info.shell_id.is_none());
    request.named_shell = Some("S1".into());
    let mut body = start(&rig, CELLS[0], source, request);
    let (collected, ()) = tokio::join!(collect(&mut body), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        rig.ctx.session_end.end(EndReason::Shutdown);
    });
    assert_eq!(collected.1, Some(RelayError::SessionEnded));
    drop(body);
    rig.drain().await;
    assert_eq!(target_deletes(&rig).len(), 1);
}

/// A failure seen by two paths of one session is audited once, and the first reason wins.
#[tokio::test]
async fn a_recording_failure_is_audited_once_whichever_path_sees_it() {
    let rig = Rig::new();
    rig.ctx.end_for_recording_failure();
    rig.ctx.end_for_recording_failure();
    assert_eq!(
        rig.ctx.session_end.reason(),
        Some(EndReason::RecordingFailed)
    );
    assert_eq!(rig.events(), vec![Seen::RecordingFailed]);
}

/// A session an administrator already ended is not re-labelled, and no recording failure is
/// audited for it.
#[tokio::test]
async fn a_recording_failure_after_a_kill_changes_nothing() {
    let rig = Rig::new();
    rig.ctx.session_end.end(EndReason::AdminKill);
    rig.ctx.end_for_recording_failure();
    assert_eq!(rig.ctx.session_end.reason(), Some(EndReason::AdminKill));
    assert!(rig.events().is_empty());
}

fn another_users_shell() -> crate::state::ShellAccess {
    crate::state::ShellAccess {
        ownership: crate::state::Ownership::NotOwner,
        kind: None,
        ending: false,
    }
}

/// The target did not use the id the client named: the shell its answer reports is the one
/// that is deleted, and the id the client named (which may be somebody else's) is not.
#[tokio::test(start_paused = true)]
async fn a_create_that_is_cut_deletes_the_id_the_answer_carries_not_the_one_named() {
    for named in [Some("VICTIM"), None] {
        let rig = Rig::new();
        rig.ctx.audit.inner.push_result(Ok(created("MADE")));
        let source = TestSource::Scripted(Scripted::new(vec![
            Step::Item(
                Duration::from_secs(1),
                UpstreamItem::Data(Bytes::from_static(b"<partial")),
            ),
            Step::Fail(Duration::from_secs(1)),
        ]));
        let mut body = start(&rig, CELLS[0], source, create_request(named, 180));
        let (_, error) = collect(&mut body).await;
        assert!(matches!(error, Some(RelayError::Upstream(_))), "{named:?}");
        rig.drain().await;
        let deleted: Vec<_> = target_deletes(&rig)
            .into_iter()
            .map(|call| call.shell_id)
            .collect();
        assert_eq!(deleted, ["MADE"], "{named:?}");
        rig.assert_conserved();
    }
}

/// An answer that cannot be read tells nothing of the shell the target made, and the id the
/// client named may be the shell of another user (or session): it is not deleted. Either kind
/// of `Create` can name one.
#[tokio::test(start_paused = true)]
async fn an_unreadable_answer_never_deletes_a_named_shell_that_is_registered_to_another() {
    let rig = Rig::new();
    *locked(&rig.ctx.state.access) = Some(another_users_shell());
    rig.ctx
        .audit
        .inner
        .push_result(Err(crate::audit_port::AuditFailure::Unparseable));
    let source = target(CELLS[0], &[say(0.0, CREATE)], usize::MAX);
    let mut body = start(&rig, CELLS[0], source, create_request(Some("VICTIM"), 180));
    let (_, error) = collect(&mut body).await;
    assert!(error.is_some());
    rig.drain().await;
    assert!(target_deletes(&rig).is_empty());
    assert!(
        rig.events().is_empty(),
        "nothing was closed, so nothing is reported: {:?}",
        rig.events()
    );
    assert!(
        !rig.ctx.state.deleted("VICTIM"),
        "its row is not touched either"
    );
    rig.assert_conserved();
}

/// The same when the session ends before the answer is audited: the answer is not read, and
/// only a free named id is deleted.
#[tokio::test(start_paused = true)]
async fn a_session_that_ends_before_the_audit_deletes_a_named_shell_only_when_nobody_has_it() {
    for (access, deletes) in [
        (None, 1),
        (Some(another_users_shell()), 0),
        (
            Some(crate::state::ShellAccess {
                ownership: crate::state::Ownership::Owner,
                kind: None,
                ending: false,
            }),
            0,
        ),
    ] {
        let rig = Rig::new();
        *locked(&rig.ctx.state.access) = access.clone();
        let source = TestSource::Scripted(Scripted::new(vec![Step::Fail(Duration::from_secs(1))]));
        let mut request = create_request(Some("S1"), 180);
        request.named_shell = Some("S1".into());
        let mut body = start(&rig, CELLS[0], source, request);
        let (_, ()) = tokio::join!(collect(&mut body), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            rig.ctx.session_end.end(EndReason::Shutdown);
        });
        drop(body);
        rig.drain().await;
        assert_eq!(target_deletes(&rig).len(), deletes, "{access:?}");
    }
}
