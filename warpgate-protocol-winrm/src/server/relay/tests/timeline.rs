//! Timers and permits: the derivation from the client's operation timeout, the
//! timeline scenarios A and B, and the bound on waiting for a permit.

use std::time::Duration;

use tokio::time::Instant;

use super::*;
use crate::audit_port::RefusalReason;
use crate::server::relay::doubles::{Mode, locked};
use crate::server::relay::keepalive::KEEPALIVE_MIN_SPACING;
use crate::server::relay::{
    BODY_IDLE, COMMIT_DEADLINE, COMPENSATE_DEADLINE, HOLD_DEADLINE, PERSIST_BOUND, Prepared,
    RECORD_FLOOR, prepare_bounded,
};
use crate::state::Ownership;

#[test]
fn the_waits_follow_the_clients_operation_timeout_over_its_whole_range() {
    for ot in 1..=86_400u64 {
        let timers = ClientTimers::for_operation_timeout(Duration::from_secs(ot));
        let ot = Duration::from_secs(ot);
        assert_eq!(timers.client_ot, ot);
        assert!(timers.prepare_by < ot, "{ot:?}");
        assert!(timers.prepare_by <= Duration::from_secs(10));
        assert!(ot < timers.hard_by, "{ot:?}");
        assert!(timers.hard_by < ot + Duration::from_secs(15), "{ot:?}");
    }
    // PowerShell's 180 s, winrs's 60 s and a user's 20 s
    let ps = ClientTimers::for_operation_timeout(Duration::from_secs(180));
    assert_eq!(
        (ps.prepare_by, ps.hard_by),
        (Duration::from_secs(10), Duration::from_secs(190))
    );
    assert_eq!(
        ClientTimers::for_operation_timeout(Duration::from_secs(20)).hard_by,
        Duration::from_secs(30)
    );
    assert_eq!(
        ClientTimers::for_operation_timeout(Duration::from_secs(4)).prepare_by,
        Duration::from_secs(2)
    );
}

#[test]
fn a_request_without_a_usable_timeout_is_given_sixty_seconds_and_no_more_than_a_day() {
    let default = ClientTimers::of_request(None);
    assert_eq!(default.client_ot, Duration::from_secs(60));
    assert_eq!(ClientTimers::of_request(Some(Duration::ZERO)), default);
    assert_eq!(
        ClientTimers::of_request(Some(Duration::from_secs(10 * 86_400))).client_ot,
        Duration::from_secs(86_400)
    );
}

#[test]
fn the_constants_keep_the_orders_the_design_relies_on() {
    assert!(BODY_IDLE < HOLD_DEADLINE);
    assert!(PERSIST_BOUND < COMMIT_DEADLINE);
    assert!(RECORD_FLOOR < COMMIT_DEADLINE);
    assert!(KEEPALIVE_MIN_SPACING < Duration::from_secs(42));
    assert!(COMPENSATE_DEADLINE <= PERSIST_BOUND);
}

/// A. A normal answer, with a free permit.
#[tokio::test(start_paused = true)]
async fn timeline_a_a_normal_answer_is_released_a_moment_after_the_target_ends() {
    let rig = Rig::new();
    let source = target(CELLS[0], &[say(3.0, LARGE)], 16 * 1024);
    let began = Instant::now();
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 180),
    );
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, None);
    assert_eq!(joined(CELLS[0], &frames), LARGE);
    assert!(
        (secs(began) - 3.0).abs() < 0.01,
        "the commit takes no time of its own: {}",
        secs(began)
    );
    assert_eq!(rig.ctx.permits.available(), rig.ctx.permits.total());
}

/// B. A large answer waits for a permit; the read timers stop while it waits.
#[tokio::test(start_paused = true)]
async fn timeline_b_the_read_timers_stop_while_a_permit_is_awaited() {
    for wait in [0.5, 40.0] {
        let rig = Rig::new();
        let mut busy: Vec<_> = (0..4)
            .map(|_| rig.ctx.permits.try_acquire().unwrap())
            .collect();
        let holder = busy.pop().unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs_f64(100.0 + wait)).await;
            drop(holder);
        });
        // the first byte at 100 s: 80 KiB, which needs a permit, and then the rest
        let big = vec![b'x'; 100 * 1024];
        let says = [say(100.0, &big[..80 * 1024]), say(0.5, &big[80 * 1024..])];
        let source = target(CELLS[0], &says, usize::MAX);
        let began = Instant::now();
        let mut body = start(
            &rig,
            CELLS[0],
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let (frames, error) = collect(&mut body).await;
        assert_eq!(error, None, "a wait of {wait} s");
        assert_eq!(joined(CELLS[0], &frames).len(), big.len());
        // 100 s to the first byte, the wait for the permit, then the last half second
        assert!(
            (secs(began) - (100.0 + wait + 0.5)).abs() < 0.01,
            "{}",
            secs(began)
        );
        drop(busy);
        rig.drain().await;
        rig.assert_conserved();
    }
}

#[tokio::test(start_paused = true)]
async fn timeline_b_without_a_permit_by_the_hard_bound_the_answer_is_refused_and_the_client_still_connected()
 {
    for (ot, hard) in [(180, 190.0), (20, 30.0)] {
        let rig = Rig::new();
        let busy: Vec<_> = (0..4)
            .map(|_| rig.ctx.permits.try_acquire().unwrap())
            .collect();
        let source = target(CELLS[1], &[say(5.0, &vec![b'x'; 80 * 1024])], usize::MAX);
        let began = Instant::now();
        let mut body = start(
            &rig,
            CELLS[1],
            source,
            request(info(RECEIVE_ACTION, Some("S")), ot),
        );
        let (frames, error) = collect(&mut body).await;
        assert_eq!(error, Some(RelayError::PermitTimeout), "ot {ot}");
        assert!(
            frames.is_empty(),
            "ot {ot}: no document is made up before it"
        );
        assert!(
            (secs(began) - hard).abs() < 0.01,
            "ot {ot}: {}",
            secs(began)
        );
        let refusals = rig.ctx.audit.refusals();
        assert_eq!(refusals.len(), 1);
        assert_eq!(refusals[0].why, RefusalReason::PermitTimeout);
        assert_eq!(rig.ctx.audit.missings(), 0);
        rig.drain().await;
        drop(busy);
        rig.assert_conserved();
    }
}

#[tokio::test(start_paused = true)]
async fn five_receives_with_the_permits_exhausted_end_by_their_own_timers_and_none_waits_on_another()
 {
    let rig = Rig::new();
    let busy: Vec<_> = (0..4)
        .map(|_| rig.ctx.permits.try_acquire().unwrap())
        .collect();
    let mut tasks = Vec::new();
    for ot in [20u64, 30, 40, 50, 60] {
        let source = target(CELLS[0], &[say(1.0, &vec![b'x'; 80 * 1024])], usize::MAX);
        let mut body = start(
            &rig,
            CELLS[0],
            source,
            request(info(RECEIVE_ACTION, Some("S")), ot),
        );
        let began = Instant::now();
        tasks.push((
            ot,
            tokio::spawn(async move {
                let (_, error) = collect(&mut body).await;
                (error, secs(began))
            }),
        ));
    }
    for (ot, task) in tasks {
        let (error, at) = task.await.unwrap();
        assert_eq!(error, Some(RelayError::PermitTimeout));
        assert!(
            (at - (ot as f64 + 10.0)).abs() < 0.01,
            "ot {ot}: ended at {at}"
        );
    }
    drop(busy);
    rig.drain().await;
    rig.assert_conserved();
}

#[tokio::test(start_paused = true)]
async fn a_stalled_holder_that_is_evicted_lets_the_waiter_through() {
    let rig = Rig::new();
    let busy: Vec<_> = (0..4)
        .map(|_| rig.ctx.permits.try_acquire().unwrap())
        .collect();
    let mut busy = busy;
    let evicted = busy.remove(0);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        drop(evicted);
    });
    let source = target(CELLS[0], &[say(1.0, &vec![b'x'; 80 * 1024])], usize::MAX);
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 180),
    );
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, None);
    assert_eq!(joined(CELLS[0], &frames).len(), 80 * 1024);
}

#[tokio::test(start_paused = true)]
async fn a_head_that_announces_a_large_answer_takes_its_permit_before_the_body_is_read() {
    let rig = Rig::new();
    let busy: Vec<_> = (0..4)
        .map(|_| rig.ctx.permits.try_acquire().unwrap())
        .collect();
    let source =
        TestSource::Scripted(Scripted::new(Scripted::message(&[b"<a/>"])).expecting(1 << 20));
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 180),
    );
    let waited =
        tokio::time::timeout(Duration::from_secs(60), futures::StreamExt::next(&mut body)).await;
    assert!(waited.is_err());
    drop(busy);
    let (frames, error) = collect(&mut body).await;
    assert_eq!((error, joined(CELLS[0], &frames)), (None, b"<a/>".to_vec()));
}

#[tokio::test(start_paused = true)]
async fn a_lookup_that_hangs_is_given_up_at_the_prepare_bound() {
    for (ot, bound) in [(180u64, 10.0), (6, 3.0)] {
        let rig = Rig::new();
        *locked(&rig.ctx.state.prepare_mode) = Mode::Hangs;
        let timers = ClientTimers::for_operation_timeout(Duration::from_secs(ot));
        let read = Instant::now();
        let outcome = prepare_bounded(&rig.ctx.state, rig.ctx.who, Some("S"), read, &timers).await;
        assert_eq!(
            outcome,
            Prepared::Unavailable {
                fault_not_before: read + Duration::from_secs_f64(bound)
            }
        );
        assert!((secs(read) - bound).abs() < 0.01);
    }
}

#[tokio::test(start_paused = true)]
async fn a_lookup_that_fails_at_once_still_has_the_client_wait_the_prepare_bound() {
    let rig = Rig::new();
    *locked(&rig.ctx.state.prepare_mode) = Mode::Fails;
    let timers = ClientTimers::for_operation_timeout(Duration::from_secs(180));
    let read = Instant::now();
    let outcome = prepare_bounded(&rig.ctx.state, rig.ctx.who, Some("S"), read, &timers).await;
    assert_eq!(
        outcome,
        Prepared::Unavailable {
            fault_not_before: read + Duration::from_secs(10)
        },
        "the fault is not sent before this moment, so a failing database is no tight loop"
    );
    assert_eq!(secs(read), 0.0);
}

#[tokio::test(start_paused = true)]
async fn a_lookup_that_answers_gives_the_access() {
    let rig = Rig::new();
    *locked(&rig.ctx.state.access) = Some(crate::state::ShellAccess {
        ownership: Ownership::Owner,
        kind: None,
        ending: false,
    });
    let timers = ClientTimers::for_operation_timeout(Duration::from_secs(180));
    let outcome = prepare_bounded(
        &rig.ctx.state,
        rig.ctx.who,
        Some("S"),
        Instant::now(),
        &timers,
    )
    .await;
    assert!(matches!(
        outcome,
        Prepared::Ready(access) if access.ownership == Ownership::Owner
    ));
}

#[tokio::test(start_paused = true)]
async fn nothing_is_made_up_once_the_request_was_sent() {
    // a silent target for longer than any client waits: no byte, no fault
    let rig = Rig::new();
    let source = TestSource::Scripted(Scripted::new(vec![
        crate::server::relay::source::scripted::Step::Silence,
    ]));
    let mut body = start(
        &rig,
        CELLS[1],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 20),
    );
    let waited = tokio::time::timeout(
        Duration::from_secs(600),
        futures::StreamExt::next(&mut body),
    )
    .await;
    assert!(waited.is_err());
    drop(body);
}
