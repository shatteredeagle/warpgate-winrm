//! Failures: nothing of a refused answer reaches the client, whichever step
//! fails and whichever cell the answer is in; and what leaving, in each phase,
//! costs.

use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use tokio::time::Instant;

use super::*;
use crate::audit_port::doubles::AuditCall;
use crate::audit_port::{AuditFailure, RefusalReason};
use crate::server::relay::doubles::{Mode, locked};
use crate::server::relay::source::scripted::Step;
use crate::session_handle::EndReason;

/// A target that sends part of the answer and then fails.
fn dying_target(cell: Cell, answer: &[u8]) -> TestSource {
    let half = Bytes::copy_from_slice(&answer[..answer.len() / 2]);
    if cell.target_sealed {
        let mut side = MockSealContext::new();
        let (ct, sealed) = seal_body(&mut side, Protocol::Spnego, answer).unwrap();
        let cut = Bytes::copy_from_slice(&sealed[..sealed.len() / 2]);
        sealed_source(
            ct,
            vec![(Duration::ZERO, Ok(cut)), (Duration::ZERO, Err(()))],
        )
    } else {
        TestSource::Tls(FrameSource::new(timed_body(vec![
            (Duration::ZERO, Ok(half)),
            (Duration::ZERO, Err(())),
        ])))
    }
}

struct Case {
    name: &'static str,
    setup: fn(&Rig),
    action: &'static str,
    shell: Option<&'static str>,
    error: RelayError,
    why: RefusalReason,
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "the answer does not parse",
            setup: |rig| {
                rig.ctx
                    .audit
                    .inner
                    .push_result(Err(AuditFailure::Unparseable))
            },
            action: RECEIVE_ACTION,
            shell: Some("S"),
            error: RelayError::Unauditable(AuditFailure::Unparseable),
            why: RefusalReason::Unparseable,
        },
        Case {
            name: "the observer is poisoned",
            setup: |rig| {
                rig.ctx
                    .audit
                    .inner
                    .push_result(Err(AuditFailure::ObserverPoisoned));
            },
            action: RECEIVE_ACTION,
            shell: Some("S"),
            error: RelayError::Unauditable(AuditFailure::ObserverPoisoned),
            why: RefusalReason::State,
        },
        Case {
            name: "the recording fails",
            setup: |rig| *locked(&rig.ctx.record.mode) = Mode::Fails,
            action: RECEIVE_ACTION,
            shell: Some("S"),
            error: RelayError::Recording,
            why: RefusalReason::Recording,
        },
        Case {
            name: "the shell cannot be stored",
            setup: |rig| {
                rig.ctx.audit.inner.push_result(Ok(created("S1")));
                *locked(&rig.ctx.state.register_mode) = Mode::Fails;
            },
            action: CREATE_ACTION,
            shell: Some("S1"),
            error: RelayError::State,
            why: RefusalReason::State,
        },
    ]
}

#[tokio::test(start_paused = true)]
async fn no_byte_of_an_answer_is_released_after_a_failure_of_the_audit_the_recording_or_the_state()
{
    for cell in CELLS {
        for case in cases() {
            let rig = Rig::new();
            (case.setup)(&rig);
            let source = target(cell, &[say(0.0, LARGE)], 8192);
            let mut body = start(
                &rig,
                cell,
                source,
                request(info(case.action, case.shell), 180),
            );
            let (frames, error) = collect(&mut body).await;
            let name = format!("{cell:?}: {}", case.name);
            assert_eq!(error, Some(case.error), "{name}");
            assert!(frames.is_empty(), "{name}: a refused answer leaves no byte");
            let refusals = rig.ctx.audit.refusals();
            assert_eq!(refusals.len(), 1, "{name}");
            assert_eq!(refusals[0].why, case.why, "{name}");
            assert_eq!(refusals[0].held_bytes, LARGE.len(), "{name}");
            assert!(!refusals[0].before_headers, "{name}");
            assert_eq!(rig.ctx.audit.missings(), 0, "{name}");
            rig.drain().await;
            rig.assert_conserved();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_refused_answer_is_recorded_with_what_was_held_and_a_note() {
    let rig = Rig::new();
    rig.ctx
        .audit
        .inner
        .push_result(Err(AuditFailure::Unparseable));
    let source = target(CELLS[0], &[say(0.0, LARGE)], 8192);
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 180),
    );
    let _ = collect(&mut body).await;
    rig.drain().await;
    let recorded = rig.ctx.record.exchanges();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].response.iter().map(Bytes::len).sum::<usize>(),
        LARGE.len()
    );
    assert!(
        recorded[0]
            .fault
            .as_deref()
            .unwrap()
            .contains("unparseable")
    );
}

#[tokio::test(start_paused = true)]
async fn a_target_that_fails_in_the_answer_is_refused_with_nothing_released() {
    for cell in CELLS {
        let rig = Rig::new();
        let mut body = start(
            &rig,
            cell,
            dying_target(cell, LARGE),
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let (frames, error) = collect(&mut body).await;
        assert!(matches!(error, Some(RelayError::Upstream(_))), "{cell:?}");
        assert!(frames.is_empty(), "{cell:?}");
        assert_eq!(rig.ctx.audit.refusals()[0].why, RefusalReason::Upstream);
        assert_eq!(
            rig.ctx.audit.audits(),
            0,
            "{cell:?}: an unfinished answer is not audited"
        );
        rig.drain().await;
        rig.assert_conserved();
    }
}

#[tokio::test(start_paused = true)]
async fn a_target_that_stops_sending_is_refused_after_the_idle_time() {
    let rig = Rig::new();
    let source = TestSource::Scripted(Scripted::new(vec![
        Step::Item(
            Duration::from_secs(3),
            UpstreamItem::Data(Bytes::from_static(b"<a>")),
        ),
        Step::Silence,
    ]));
    let began = Instant::now();
    let mut body = start(
        &rig,
        CELLS[1],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 180),
    );
    let (frames, error) = collect(&mut body).await;
    assert!(matches!(error, Some(RelayError::Upstream(_))));
    assert!(frames.is_empty());
    assert!(
        (secs(began) - 18.0).abs() < 0.01,
        "3 s to the first byte, then BODY_IDLE: {}",
        secs(began)
    );
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_trickles_is_refused_when_its_read_time_is_used_up() {
    let rig = Rig::new();
    let mut steps: Vec<Step> = (0..20)
        .map(|_| {
            Step::Item(
                Duration::from_secs(9),
                UpstreamItem::Data(Bytes::from_static(b".")),
            )
        })
        .collect();
    steps.push(Step::Silence);
    let began = Instant::now();
    let mut body = start(
        &rig,
        CELLS[0],
        TestSource::Scripted(Scripted::new(steps)),
        request(info(RECEIVE_ACTION, Some("S")), 180),
    );
    let (frames, error) = collect(&mut body).await;
    assert!(matches!(error, Some(RelayError::Upstream(_))));
    assert!(frames.is_empty());
    // the first byte at 9 s, then HOLD_DEADLINE of read time
    assert!((secs(began) - 69.0).abs() < 0.01, "{}", secs(began));
    assert_eq!(rig.ctx.audit.refusals()[0].why, RefusalReason::Upstream);
}

mod leaving {
    use super::*;

    fn long_poll() -> TestSource {
        TestSource::Scripted(Scripted::new(vec![Step::Silence]))
    }

    async fn gone_after(body: &mut RelayBody, secs: u64) {
        let waited = tokio::time::timeout(Duration::from_secs(secs), body.next()).await;
        assert!(waited.is_err(), "the body had nothing to give yet");
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_leaves_a_long_poll_closes_its_request_without_an_event() {
        let rig = Rig::new();
        let mut body = start(
            &rig,
            CELLS[0],
            long_poll(),
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        gone_after(&mut body, 60).await;
        drop(body);
        rig.drain().await;
        assert_eq!(rig.ctx.audit.missings(), 1);
        assert!(rig.ctx.audit.refusals().is_empty());
        assert_eq!(rig.ctx.audit.audits(), 0);
        // what was held (nothing) is recorded all the same
        assert_eq!(rig.ctx.record.exchanges().len(), 1);
        rig.assert_conserved();
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_leaves_with_a_large_hold_gives_the_permit_back() {
        let rig = Rig::new();
        let source = TestSource::Scripted(Scripted::new(vec![
            Step::Item(
                Duration::ZERO,
                UpstreamItem::Data(Bytes::from(vec![b'x'; 70 * 1024])),
            ),
            Step::Silence,
        ]));
        let mut body = start(
            &rig,
            CELLS[0],
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        gone_after(&mut body, 10).await;
        assert_eq!(rig.ctx.permits.available(), rig.ctx.permits.total() - 1);
        drop(body);
        // the permit stays with what was held until its recording is queued
        rig.drain().await;
        assert_eq!(rig.ctx.permits.available(), rig.ctx.permits.total());
        assert_eq!(rig.ctx.audit.missings(), 1);
        assert_eq!(
            rig.ctx.record.exchanges()[0]
                .response
                .iter()
                .map(Bytes::len)
                .sum::<usize>(),
            70 * 1024
        );
        rig.assert_conserved();
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_leaves_while_it_waits_for_a_permit_costs_none() {
        let rig = Rig::new();
        let busy: Vec<_> = (0..4)
            .map(|_| rig.ctx.permits.try_acquire().unwrap())
            .collect();
        let source = TestSource::Scripted(Scripted::new(vec![
            Step::Item(
                Duration::ZERO,
                UpstreamItem::Data(Bytes::from(vec![b'x'; 70 * 1024])),
            ),
            Step::Silence,
        ]));
        let mut body = start(
            &rig,
            CELLS[0],
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        gone_after(&mut body, 30).await;
        drop(body);
        rig.drain().await;
        assert_eq!(rig.ctx.audit.missings(), 1);
        drop(busy);
        rig.assert_conserved();
    }

    /// During the commit nothing the client does reaches the commit task.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_leaves_during_the_audit_does_not_stop_the_commit() {
        let rig = Rig::new();
        let (mode, gate) = Mode::held();
        *locked(&rig.ctx.audit.gate) = mode;
        let source = target(CELLS[0], &[say(0.0, LARGE)], 16 * 1024);
        let mut body = start(
            &rig,
            CELLS[0],
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        gone_after(&mut body, 10).await;
        drop(body);
        tokio::time::sleep(Duration::from_secs(5)).await;
        // the audit is still waiting, and its answer still holds its permit
        assert_eq!(rig.ctx.permits.available(), rig.ctx.permits.total() - 1);
        gate.notify_one();
        rig.drain().await;
        assert_eq!(rig.ctx.audit.missings(), 0);
        assert!(rig.ctx.audit.refusals().is_empty());
        assert_eq!(rig.ctx.record.exchanges().len(), 1);
        assert_eq!(rig.ctx.state.persisted().len(), 1);
        rig.assert_conserved();
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_leaves_while_the_answer_is_released_changes_nothing_more() {
        let rig = Rig::new();
        let source = target(CELLS[0], &[say(0.0, LARGE)], 16 * 1024);
        let mut body = start(
            &rig,
            CELLS[0],
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let first = body.next().await.unwrap().unwrap();
        assert!(!first.is_empty());
        drop(body);
        rig.drain().await;
        assert_eq!(rig.ctx.audit.missings(), 0);
        assert!(rig.ctx.audit.refusals().is_empty());
        rig.assert_conserved();
    }

    #[tokio::test(start_paused = true)]
    async fn the_connection_ending_stops_a_hold() {
        let rig = Rig::new();
        let request = request(info(RECEIVE_ACTION, Some("S")), 180);
        let connection = request.connection.clone();
        let mut body = start(&rig, CELLS[0], long_poll(), request);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            connection.cancel();
        });
        let (_, error) = collect(&mut body).await;
        assert_eq!(error, Some(RelayError::ClientGone));
        drop(body);
        rig.drain().await;
        assert_eq!(rig.ctx.audit.missings(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_session_ending_stops_a_hold_without_a_refusal() {
        let rig = Rig::new();
        let mut body = start(
            &rig,
            CELLS[0],
            long_poll(),
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let end = rig.ctx.session_end.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            end.end(EndReason::AdminKill);
        });
        let (_, error) = collect(&mut body).await;
        assert_eq!(error, Some(RelayError::SessionEnded));
        drop(body);
        rig.drain().await;
        assert_eq!(rig.ctx.audit.missings(), 1);
        assert!(rig.ctx.audit.refusals().is_empty());
        rig.assert_conserved();
    }

    #[tokio::test(start_paused = true)]
    async fn the_request_is_closed_once_however_the_hold_ends() {
        // a failure closes it with a refusal; the drop that follows adds nothing
        let rig = Rig::new();
        rig.ctx
            .audit
            .inner
            .push_result(Err(AuditFailure::Unparseable));
        let source = target(CELLS[0], &[say(0.0, FAULT)], usize::MAX);
        let mut body = start(
            &rig,
            CELLS[0],
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let _ = collect(&mut body).await;
        drop(body);
        rig.drain().await;
        let closings = rig
            .ctx
            .audit
            .calls()
            .iter()
            .filter(|call| matches!(call, AuditCall::Refused(_) | AuditCall::Missing { .. }))
            .count();
        assert_eq!(closings, 1);
    }
}

/// A source that ends in the middle of a message did not give an answer.
#[tokio::test(start_paused = true)]
async fn a_source_that_ends_without_ending_the_message_is_refused() {
    for cell in CELLS {
        let rig = Rig::new();
        let source = TestSource::Scripted(Scripted::new(vec![Step::Item(
            Duration::ZERO,
            UpstreamItem::Data(Bytes::from_static(b"<s:Envelope")),
        )]));
        let mut body = start(
            &rig,
            cell,
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let (frames, error) = collect(&mut body).await;
        assert!(
            matches!(error, Some(RelayError::Upstream(_))),
            "{cell:?}: {error:?}"
        );
        assert!(frames.is_empty(), "{cell:?}");
        assert_eq!(rig.ctx.audit.audits(), 0);
        assert_eq!(rig.ctx.audit.refusals()[0].why, RefusalReason::Upstream);
    }
}

/// Bytes in front of a Keepalive are no part of it: a message that is a Keepalive
/// with something before it is not forwarded as one, but held and audited.
#[tokio::test(start_paused = true)]
async fn bytes_in_front_of_a_keepalive_keep_it_from_being_forwarded() {
    for cell in CELLS {
        let rig = Rig::new();
        let source = TestSource::Scripted(Scripted::new(vec![
            Step::Item(Duration::ZERO, UpstreamItem::Data(Bytes::from_static(&[1]))),
            Step::Item(Duration::ZERO, UpstreamItem::Data(keepalive())),
            Step::Item(Duration::ZERO, UpstreamItem::EndOfMessage),
        ]));
        let mut body = start(&rig, cell, source, request(info(RECEIVE_ACTION, None), 180));
        let (frames, error) = collect(&mut body).await;
        assert_eq!(error, None, "{cell:?}");
        assert_eq!(
            rig.ctx.audit.audits(),
            1,
            "{cell:?}: audited like any answer"
        );
        assert_eq!(
            joined(cell, &frames),
            [&[1u8][..], &keepalive()].concat(),
            "{cell:?}"
        );
        assert_eq!(rig.ctx.record.exchanges()[0].meta.keepalives_forwarded, 0);
    }
}
