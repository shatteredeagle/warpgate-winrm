//! The four cells: what reaches the client for a good answer, for Keepalives
//! ahead of it, and for answers that are not one.

use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use tokio::time::Instant;

use super::*;
use crate::audit_port::RefusalReason;

#[tokio::test(start_paused = true)]
async fn a_good_answer_reaches_the_client_after_the_audit_the_recording_and_the_state() {
    for cell in CELLS {
        let rig = Rig::new();
        let source = target(cell, &[say(3.0, LARGE)], 16 * 1024);
        let mut body = start(
            &rig,
            cell,
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let began = Instant::now();

        let first = body.next().await.unwrap().unwrap();
        assert!(
            (secs(began) - 3.0).abs() < 0.01,
            "{cell:?}: the answer comes when the target has it"
        );
        // everything that must precede the first byte has happened
        let trace = rig.trace.all();
        let at = |what: &str| {
            rig.trace
                .position(what)
                .unwrap_or_else(|| panic!("{cell:?}: {what} in {trace:?}"))
        };
        assert!(at("audit end") < at("flush"), "{cell:?}");
        assert!(at("flush") < at("record start"), "{cell:?}");
        assert!(at("record end") < at("persist"), "{cell:?}");
        assert!(at("persist") < at("persisted"), "{cell:?}");
        // and what reaches the client is the answer, whole
        let mut frames = vec![first];
        let (rest, error) = collect(&mut body).await;
        frames.extend(rest);
        assert_eq!(error, None, "{cell:?}");
        assert_eq!(joined(cell, &frames), LARGE, "{cell:?}");
        if cell.client_sealed {
            assert_eq!(
                frames.len(),
                1,
                "{cell:?}: one sealed document for the answer"
            );
        }
        assert_eq!(rig.ctx.audit.audits(), 1, "{cell:?}");
        assert!(rig.ctx.audit.refusals().is_empty() && rig.ctx.audit.missings() == 0);
        let recorded = rig.ctx.record.exchanges();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].response.iter().map(Bytes::len).sum::<usize>(),
            LARGE.len(),
            "{cell:?}: the recording holds the held chunks"
        );
        rig.drain().await;
        rig.assert_conserved();
    }
}

#[tokio::test(start_paused = true)]
async fn the_answer_may_arrive_in_pieces_of_one_byte() {
    for cell in CELLS {
        let rig = Rig::new();
        let source = target(cell, &[say(0.0, CREATE)], 1);
        let mut body = start(&rig, cell, source, request(info(RECEIVE_ACTION, None), 180));
        let (frames, error) = collect(&mut body).await;
        assert_eq!(error, None, "{cell:?}");
        assert_eq!(joined(cell, &frames), CREATE, "{cell:?}");
        rig.drain().await;
        rig.assert_conserved();
    }
}

#[tokio::test(start_paused = true)]
async fn a_small_answer_holds_no_permit() {
    let rig = Rig::new();
    let source = target(CELLS[0], &[say(0.0, CREATE)], 512);
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, None), 180),
    );
    let held = rig.ctx.permits.available();
    let (_, error) = collect(&mut body).await;
    assert_eq!(error, None);
    assert_eq!(held, rig.ctx.permits.total());
    assert_eq!(rig.ctx.permits.available(), rig.ctx.permits.total());
}

#[tokio::test(start_paused = true)]
async fn an_empty_answer_is_audited_and_recorded_and_sealed_as_nothing() {
    for cell in CELLS {
        let rig = Rig::new();
        let source = if cell.target_sealed {
            sealed_source(
                warpgate_winrm_seal::content_type_header(Protocol::Spnego, false),
                Vec::new(),
            )
        } else {
            TestSource::Scripted(Scripted::new(vec![]))
        };
        let mut body = start(
            &rig,
            cell,
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let (frames, error) = collect(&mut body).await;
        assert_eq!((frames.len(), error), (0, None), "{cell:?}");
        assert_eq!(rig.ctx.audit.audits(), 1, "{cell:?}");
        assert_eq!(rig.ctx.record.exchanges().len(), 1, "{cell:?}");
        rig.drain().await;
        rig.assert_conserved();
    }
}

/// The Keepalives of a long poll reach the client as they complete, on every
/// leg, ahead of the answer; the read timers do not run while they come.
#[tokio::test(start_paused = true)]
async fn keepalives_over_three_minutes_are_forwarded_as_they_arrive() {
    for cell in CELLS {
        let rig = Rig::new();
        let (ka, answer) = lab_pieces();
        let says = [
            say(42.0, &ka),
            say(42.0, &ka),
            say(42.0, &ka),
            say(42.0, &ka),
            say(12.0, &answer),
        ];
        let source = target(cell, &says, usize::MAX);
        let mut body = start(
            &rig,
            cell,
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let began = Instant::now();
        let mut keepalives = Vec::new();
        for n in 1..=4u32 {
            keepalives.push(body.next().await.unwrap().unwrap());
            assert!(
                (secs(began) - f64::from(42 * n)).abs() < 0.01,
                "{cell:?}: Keepalive {n} left at {}",
                secs(began)
            );
            assert_eq!(
                rig.ctx.audit.audits(),
                0,
                "{cell:?}: the answer is not audited while the Keepalives come"
            );
        }
        assert_eq!(
            decode(cell, &keepalives),
            vec![ka.to_vec(); 4],
            "{cell:?}: each as a document of its own"
        );
        let (rest, error) = collect(&mut body).await;
        assert_eq!(error, None, "{cell:?}: HOLD_DEADLINE did not run");
        let all: Vec<Bytes> = keepalives.into_iter().chain(rest).collect();
        let documents = decode(cell, &all);
        assert_eq!(
            documents
                .iter()
                .skip(4)
                .flatten()
                .copied()
                .collect::<Vec<u8>>(),
            answer.to_vec(),
            "{cell:?}"
        );
        // every forwarded document is recorded, and counted
        let recorded = rig.ctx.record.exchanges();
        assert_eq!(recorded[0].keepalive_documents.len(), 4);
        assert_eq!(recorded[0].meta.keepalives_forwarded, 4);
        rig.drain().await;
        rig.assert_conserved();
    }
}

#[tokio::test(start_paused = true)]
async fn the_target_sending_no_keepalive_gets_none_before_the_answer() {
    for cell in CELLS {
        let rig = Rig::new();
        let source = target(cell, &[say(100.0, FAULT)], usize::MAX);
        let mut body = start(
            &rig,
            cell,
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let waited = tokio::time::timeout(Duration::from_secs(99), body.next()).await;
        assert!(
            waited.is_err(),
            "{cell:?}: nothing is made up while the target is silent"
        );
        let (frames, error) = collect(&mut body).await;
        assert_eq!(error, None, "{cell:?}");
        assert_eq!(joined(cell, &frames), FAULT, "{cell:?}");
        assert_eq!(rig.ctx.record.exchanges()[0].meta.keepalives_forwarded, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_keepalive_too_soon_after_the_last_is_dropped_and_counted() {
    for cell in CELLS {
        let rig = Rig::new();
        let (ka, answer) = lab_pieces();
        let source = target(
            cell,
            &[say(1.0, &ka), say(5.0, &ka), say(5.0, &answer)],
            usize::MAX,
        );
        let mut body = start(
            &rig,
            cell,
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let (frames, error) = collect(&mut body).await;
        assert_eq!(error, None, "{cell:?}");
        assert_eq!(
            decode(cell, &frames).concat(),
            [ka.as_ref(), answer.as_ref()].concat(),
            "{cell:?}: one Keepalive, then the answer"
        );
        let recorded = rig.ctx.record.exchanges();
        assert_eq!(
            (
                recorded[0].meta.keepalives_forwarded,
                recorded[0].meta.keepalives_dropped
            ),
            (1, 1),
            "{cell:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_eleven_minute_long_poll_forwards_every_keepalive() {
    let cell = CELLS[0];
    let rig = Rig::new();
    let (ka, answer) = lab_pieces();
    let mut says: Vec<Say> = (0..16).map(|_| say(42.0, &ka)).collect();
    says.push(say(1.0, &answer));
    let source = target(cell, &says, usize::MAX);
    let mut body = start(
        &rig,
        cell,
        source,
        request(info(RECEIVE_ACTION, Some("S")), 900),
    );
    let (frames, error) = collect(&mut body).await;
    assert_eq!(error, None);
    assert_eq!(frames.len(), 17);
    assert_eq!(rig.ctx.record.exchanges()[0].meta.keepalives_forwarded, 16);
}

/// L6: a body of four Keepalives and a fault in one frame is five documents.
#[tokio::test(start_paused = true)]
async fn keepalives_and_a_fault_in_one_frame_are_one_answer_for_every_cell() {
    for cell in CELLS {
        let rig = Rig::new();
        let ka = keepalive();
        let body_bytes = [ka.as_ref(), ka.as_ref(), ka.as_ref(), ka.as_ref(), FAULT].concat();
        let source = target(cell, &[say(0.0, &body_bytes)], usize::MAX);
        let mut body = start(
            &rig,
            cell,
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let (frames, error) = collect(&mut body).await;
        assert_eq!(error, None, "{cell:?}");
        // all four arrive at once: spacing keeps the first
        assert_eq!(
            decode(cell, &frames).concat(),
            [ka.as_ref(), FAULT].concat(),
            "{cell:?}"
        );
        let meta = &rig.ctx.record.exchanges()[0].meta;
        assert_eq!((meta.keepalives_forwarded, meta.keepalives_dropped), (1, 3));
        // what was audited is the fault alone
        assert_eq!(
            rig.ctx.audit.calls().iter().find_map(|call| match call {
                crate::audit_port::doubles::AuditCall::Audit { bytes, .. } => Some(*bytes),
                _ => None,
            }),
            Some(FAULT.len()),
            "{cell:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_second_answer_is_refused_with_nothing_released() {
    for cell in CELLS {
        let rig = Rig::new();
        // in one body for a TLS target, as two messages for a sealed one
        let says = if cell.target_sealed {
            vec![say(0.0, FAULT), say(0.0, FAULT)]
        } else {
            vec![say(0.0, &[FAULT, FAULT].concat())]
        };
        let source = target(cell, &says, usize::MAX);
        let mut body = start(
            &rig,
            cell,
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let (frames, error) = collect(&mut body).await;
        assert_eq!(error, Some(RelayError::ExtraAnswer), "{cell:?}");
        assert!(frames.is_empty(), "{cell:?}: no byte of a refused answer");
        let refusals = rig.ctx.audit.refusals();
        assert_eq!(refusals.len(), 1);
        assert_eq!(refusals[0].why, RefusalReason::ExtraMessage);
        assert_eq!(
            rig.ctx.audit.audits(),
            0,
            "{cell:?}: refused before the audit"
        );
        rig.drain().await;
        rig.assert_conserved();
    }
}

/// The Keepalive in front of two answers is sent before the refusal, so that the count the
/// refusal reports is what the client was sent.
#[tokio::test(start_paused = true)]
async fn the_keepalives_counted_in_a_refusal_were_sent() {
    for cell in CELLS {
        let rig = Rig::new();
        let ka = keepalive();
        let says = if cell.target_sealed {
            vec![say(0.0, &[ka.as_ref(), FAULT].concat()), say(0.0, FAULT)]
        } else {
            vec![say(0.0, &[ka.as_ref(), FAULT, FAULT].concat())]
        };
        let source = target(cell, &says, usize::MAX);
        let mut body = start(
            &rig,
            cell,
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let (frames, error) = collect(&mut body).await;
        assert_eq!(error, Some(RelayError::ExtraAnswer), "{cell:?}");
        assert_eq!(decode(cell, &frames).concat(), ka.as_ref(), "{cell:?}");
        let refusals = rig.ctx.audit.refusals();
        assert_eq!(refusals.len(), 1, "{cell:?}");
        assert_eq!(refusals[0].keepalives_forwarded, 1, "{cell:?}");
        rig.drain().await;
        rig.assert_conserved();
    }
}

#[tokio::test(start_paused = true)]
async fn keepalives_and_no_answer_are_refused() {
    for cell in CELLS {
        let rig = Rig::new();
        let source = target(cell, &[say(1.0, &keepalive())], usize::MAX);
        let mut body = start(
            &rig,
            cell,
            source,
            request(info(RECEIVE_ACTION, Some("S")), 180),
        );
        let (_, error) = collect(&mut body).await;
        assert!(matches!(error, Some(RelayError::Upstream(_))), "{cell:?}");
        assert_eq!(rig.ctx.audit.refusals()[0].why, RefusalReason::Upstream);
        assert_eq!(rig.ctx.audit.refusals()[0].keepalives_forwarded, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn four_mib_is_held_and_one_byte_more_is_refused() {
    for cell in CELLS {
        let rig = Rig::new();
        let exact = vec![b'x'; MAX_HELD];
        let source = target(cell, &[say(0.0, &exact)], 64 * 1024);
        let mut body = start(&rig, cell, source, request(info(RECEIVE_ACTION, None), 180));
        let (frames, error) = collect(&mut body).await;
        assert_eq!(error, None, "{cell:?}: 4 MiB exactly");
        assert_eq!(joined(cell, &frames).len(), MAX_HELD);
        rig.drain().await;
        rig.assert_conserved();

        let rig = Rig::new();
        let over = vec![b'x'; MAX_HELD + 1];
        let source = target(cell, &[say(0.0, &over)], 64 * 1024);
        let mut body = start(&rig, cell, source, request(info(RECEIVE_ACTION, None), 180));
        let (frames, error) = collect(&mut body).await;
        assert_eq!(error, Some(RelayError::OverCap), "{cell:?}");
        assert!(
            frames.is_empty(),
            "{cell:?}: no body byte of a refused answer"
        );
        let refusals = rig.ctx.audit.refusals();
        assert_eq!(refusals.len(), 1, "{cell:?}");
        assert_eq!(refusals[0].why, RefusalReason::OverCap);
        assert_eq!(refusals[0].status, Some(200));
        assert_eq!(rig.ctx.audit.audits(), 0);
        rig.drain().await;
        rig.assert_conserved();
        assert_eq!(
            rig.ctx.record.exchanges().len(),
            1,
            "{cell:?}: the refusal is recorded"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_known_to_be_too_large_is_refused_before_the_head() {
    let rig = Rig::new();
    let source = TestSource::Scripted(
        Scripted::new(Scripted::message(&[b"x"]))
            .expecting(MAX_HELD as u64 + SEAL_OVERHEAD as u64 + 1),
    );
    let refused = relay(
        rig.ctx.clone(),
        source,
        TestLeg::new(CELLS[0]),
        request(info(RECEIVE_ACTION, None), 180),
    );
    assert_eq!(refused.err(), Some(RelayError::OverCap));
    let refusals = rig.ctx.audit.refusals();
    assert_eq!(refusals.len(), 1);
    assert!(refusals[0].before_headers);
    // a TLS target's answer has no framing: its announced length is the answer's
    let rig = Rig::new();
    let tls = |len: u64| {
        TestSource::Tls(
            FrameSource::new(timed_body(vec![(
                Duration::ZERO,
                Ok(Bytes::from_static(b"x")),
            )]))
            .with_expected_len(Some(len)),
        )
    };
    let early = |rig: &Rig, len: u64| {
        relay(
            rig.ctx.clone(),
            tls(len),
            TestLeg::new(CELLS[0]),
            request(info(RECEIVE_ACTION, None), 180),
        )
        .err()
    };
    assert_eq!(early(&rig, MAX_HELD as u64 + 1), Some(RelayError::OverCap));
    assert_eq!(early(&rig, MAX_HELD as u64), None);
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_cannot_be_audited_is_refused_before_the_head() {
    let rig = Rig::new();
    rig.ctx
        .audit
        .inner
        .fail_begin(crate::audit_port::AuditFailure::ObserverPoisoned);
    let refused = relay(
        rig.ctx.clone(),
        TestSource::Scripted(Scripted::new(vec![])),
        TestLeg::new(CELLS[0]),
        request(info(RECEIVE_ACTION, None), 180),
    );
    assert!(matches!(refused.err(), Some(RelayError::Unauditable(_))));
    assert!(rig.ctx.audit.refusals()[0].before_headers);
}

/// The head can go out at once: relaying starts reading nothing.
#[tokio::test(start_paused = true)]
async fn relaying_reads_nothing_until_the_body_is_polled() {
    let rig = Rig::new();
    let source = TestSource::Scripted(Scripted::new(vec![
        super::super::source::scripted::Step::Silence,
    ]));
    let body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, None), 180),
    );
    assert_eq!(rig.trace.all(), vec!["begin"]);
    drop(body);
}

mod sealed_framing {
    use super::*;

    /// Messages sealed one after the other, as a target sends them.
    fn wire(messages: &[&[u8]]) -> (String, Vec<u8>) {
        let mut side = MockSealContext::new();
        let mut content_type = String::new();
        let mut wire = Vec::new();
        for message in messages {
            let (ct, sealed) = seal_body(&mut side, Protocol::Spnego, message).unwrap();
            content_type = ct;
            wire.extend_from_slice(&sealed);
        }
        (content_type, wire)
    }

    async fn read_messages(
        content_type: &str,
        wire: &[u8],
        chunk: usize,
    ) -> Result<Vec<Vec<u8>>, ()> {
        let pieces = wire
            .chunks(chunk)
            .map(|piece| (Duration::ZERO, Ok(Bytes::copy_from_slice(piece))))
            .collect();
        let mut source = sealed_source(content_type.to_owned(), pieces);
        let mut messages = Vec::new();
        let mut current = Vec::new();
        loop {
            match source.next().await {
                Ok(Some(UpstreamItem::Data(data))) => current.extend_from_slice(&data),
                Ok(Some(UpstreamItem::EndOfMessage)) => messages.push(std::mem::take(&mut current)),
                Ok(None) => return Ok(messages),
                Err(_) => return Err(()),
            }
        }
    }

    #[tokio::test]
    async fn the_boundaries_of_the_messages_do_not_depend_on_how_the_bytes_arrive() {
        let (ct, wire) = wire(&[b"<one/>", b"", FAULT, &[b'x'; 3000]]);
        for chunk in [1, 2, 7, 64, 1000, wire.len()] {
            let messages = read_messages(&ct, &wire, chunk).await.unwrap();
            assert_eq!(messages.len(), 4, "chunk {chunk}");
            assert_eq!(messages[0], b"<one/>");
            assert_eq!(messages[2], FAULT);
            assert_eq!(messages[3].len(), 3000);
        }
    }

    #[tokio::test]
    async fn a_target_that_closes_inside_a_message_is_an_error() {
        let (ct, wire) = wire(&[FAULT]);
        let cut = &wire[..wire.len() - 10];
        assert!(read_messages(&ct, cut, 100).await.is_err());
    }

    #[tokio::test]
    async fn a_message_out_of_sequence_is_an_error() {
        let mut side = MockSealContext::new();
        let _skipped = seal_body(&mut side, Protocol::Spnego, b"<a/>").unwrap();
        let (ct, second) = seal_body(&mut side, Protocol::Spnego, b"<b/>").unwrap();
        assert!(read_messages(&ct, &second, 100).await.is_err());
    }

    #[tokio::test]
    async fn a_message_above_the_cap_is_an_error() {
        let big = vec![b'x'; MAX_HELD + SEAL_OVERHEAD + 1];
        let (ct, wire) = wire(&[&big]);
        assert!(read_messages(&ct, &wire, 1 << 20).await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn a_sealed_target_that_dies_in_the_answer_refuses_it_and_leaves_the_connection_flagged() {
    let rig = Rig::new();
    let mut side = MockSealContext::new();
    let (ct, sealed) = seal_body(&mut side, Protocol::Spnego, LARGE).unwrap();
    let cut = Bytes::copy_from_slice(&sealed[..sealed.len() / 2]);
    let source = sealed_source(
        ct,
        vec![(Duration::ZERO, Ok(cut)), (Duration::ZERO, Err(()))],
    );
    let mut body = start(
        &rig,
        CELLS[2],
        source,
        request(info(RECEIVE_ACTION, None), 180),
    );
    let (frames, error) = collect(&mut body).await;
    assert!(matches!(error, Some(RelayError::Upstream(_))));
    assert!(frames.is_empty());
    assert_eq!(rig.ctx.audit.refusals()[0].why, RefusalReason::Upstream);
}

#[derive(Clone, Default)]
struct Marks(Arc<Mutex<Vec<&'static str>>>);

impl super::super::ReleaseMark for Marks {
    fn start(&self) {
        self.0.lock().unwrap().push("start");
    }

    fn end(&self) {
        self.0.lock().unwrap().push("end");
    }
}

/// The release is what the connection watches for a stalled client: it starts
/// when the audited answer starts to go out, not while a long poll waits.
#[tokio::test(start_paused = true)]
async fn the_release_clock_runs_from_the_first_frame_of_the_release_to_the_last() {
    let rig = Rig::new();
    let marks = Marks::default();
    let source = target(CELLS[0], &[say(90.0, LARGE)], 16 * 1024);
    let mut request = request(info(RECEIVE_ACTION, Some("S")), 180);
    request.release_clock = Some(Box::new(marks.clone()));
    let mut body = start(&rig, CELLS[0], source, request);
    // a long poll: 80 s with no release and no clock
    let waited = tokio::time::timeout(Duration::from_secs(80), body.next()).await;
    assert!(waited.is_err());
    assert!(marks.0.lock().unwrap().is_empty());
    let first = body.next().await.unwrap().unwrap();
    assert_eq!(*marks.0.lock().unwrap(), vec!["start"]);
    drop(first);
    let (_, error) = collect(&mut body).await;
    assert_eq!(error, None);
    assert_eq!(*marks.0.lock().unwrap(), vec!["start", "end"]);
}

#[tokio::test(start_paused = true)]
async fn the_release_clock_ends_when_the_client_leaves_in_the_middle() {
    let rig = Rig::new();
    let marks = Marks::default();
    let source = target(CELLS[0], &[say(0.0, LARGE)], 16 * 1024);
    let mut request = request(info(RECEIVE_ACTION, Some("S")), 180);
    request.release_clock = Some(Box::new(marks.clone()));
    let mut body = start(&rig, CELLS[0], source, request);
    let _ = body.next().await.unwrap().unwrap();
    drop(body);
    assert_eq!(*marks.0.lock().unwrap(), vec!["start", "end"]);
}

#[tokio::test(start_paused = true)]
async fn nothing_more_is_sent_once_the_session_ends_during_the_release() {
    let rig = Rig::new();
    let source = target(CELLS[0], &[say(0.0, LARGE)], 16 * 1024);
    let mut body = start(
        &rig,
        CELLS[0],
        source,
        request(info(RECEIVE_ACTION, Some("S")), 180),
    );
    let _ = body.next().await.unwrap().unwrap();
    rig.ctx
        .session_end
        .end(crate::session_handle::EndReason::AdminKill);
    let next = body.next().await.unwrap();
    assert_eq!(next, Err(RelayError::SessionEnded));
    assert!(body.next().await.is_none());
}

#[derive(Clone, Default)]
struct Overdue(Arc<std::sync::atomic::AtomicBool>);

impl super::super::ReleaseMark for Overdue {
    fn start(&self) {}

    fn end(&self) {}

    fn overdue(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The connection's watch gives up on a client that does not read: the answer was audited,
/// and the refusal says it was not delivered.
#[tokio::test(start_paused = true)]
async fn a_release_that_the_connection_cut_as_overdue_is_refused_as_client_stalled() {
    let rig = Rig::new();
    let overdue = Overdue::default();
    let source = target(CELLS[0], &[say(0.0, LARGE)], 16 * 1024);
    let mut request = request(info(RECEIVE_ACTION, Some("S")), 180);
    request.release_clock = Some(Box::new(overdue.clone()));
    let mut body = start(&rig, CELLS[0], source, request);
    let _ = body.next().await.unwrap().unwrap();
    assert!(rig.ctx.audit.refusals().is_empty());
    overdue.0.store(true, std::sync::atomic::Ordering::SeqCst);
    drop(body);
    let refusals = rig.ctx.audit.refusals();
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].why, RefusalReason::ClientStalled);
    assert_eq!(refusals[0].status, Some(200));
}

/// A client that leaves in the middle of a release for another reason is not a stall.
#[tokio::test(start_paused = true)]
async fn a_client_that_leaves_during_the_release_is_not_reported_as_stalled() {
    let rig = Rig::new();
    let source = target(CELLS[0], &[say(0.0, LARGE)], 16 * 1024);
    let mut request = request(info(RECEIVE_ACTION, Some("S")), 180);
    request.release_clock = Some(Box::new(Overdue::default()));
    let mut body = start(&rig, CELLS[0], source, request);
    let _ = body.next().await.unwrap().unwrap();
    drop(body);
    assert!(rig.ctx.audit.refusals().is_empty());
}
