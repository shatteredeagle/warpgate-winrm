//! The audit of an answer that is held as chunks.
//!
//! An answer is audited in two passes over the same chunks. The first, [`ResponseAudit::scan`],
//! validates the answer and digests it; it is a pure function of the chunks and needs no
//! observer, so it runs before and outside the observer's lock. The second,
//! [`ExchangeObserver::audit_answer`], runs under the lock: it recognises a repeated answer,
//! feeds the PowerShell decoder, emits the events and returns what the answer changes about
//! shells ([`Audited`]). An answer that fails the first pass, or that the audit refuses for any
//! other reason before the second, has not touched the decoder, so nothing is reset for it.

use bytes::Bytes;
use warpgate_core::logging::WinRmAuditEvent;
use warpgate_winrm_psrp::Direction as PsrpDirection;
use warpgate_winrm_soap::{
    CommandState, Envelope, Operation, ParseError, ShellKind, parse_envelope_chunks,
};

use super::replay::{AnswerHash, HashingSink};
use super::{
    ExchangeObserver, Pending, RequestInfo, STATE_URI_PREFIX, audit_limits, negotiated_compression,
};
use crate::audit_port::{
    AuditFailure, Audited, CreatedShell, ExchangeMeta, Refusal as AnswerRefusal,
};
use crate::state::{ShellEffect, shell_kind_name};

/// The WS-Man fault code of a `Receive` that ran into its `OperationTimeout`: the routine end
/// of a long poll.
const OPERATION_TIMEOUT_CODE: &str = "2150858793";
/// Win32 `ERROR_OPERATION_ABORTED`: what the target answers to the `Receive` that is still
/// pending when its shell is deleted.
const OPERATION_ABORTED_CODE: &str = "995";

enum Scan {
    /// [`ResponseAudit::scan`] has not run
    Pending,
    /// The answer has no body
    Empty,
    Parsed {
        envelope: Box<Envelope>,
        /// `None` when a stream was cut at the parser's limit
        hash: Option<AnswerHash>,
    },
    Unreadable(ParseError),
}

/// One answer on its way through the audit.
pub struct ResponseAudit {
    request: RequestInfo,
    status: u16,
    scan: Scan,
}

impl ResponseAudit {
    /// The answer with HTTP status `status` to `request`.
    pub fn begin(request: &RequestInfo, status: u16) -> Self {
        Self {
            request: request.clone(),
            status,
            scan: Scan::Pending,
        }
    }

    pub const fn request(&self) -> &RequestInfo {
        &self.request
    }

    /// Pass 1: parses the answer and digests it. Keeps no stream text and touches no observer.
    #[must_use]
    pub fn scan(mut self, chunks: &[Bytes]) -> Self {
        self.scan = if chunks.iter().all(Bytes::is_empty) {
            Scan::Empty
        } else {
            let mut sink = HashingSink::default();
            match parse_envelope_chunks(chunks, &audit_limits(), Some(&mut sink)) {
                Ok(envelope) => {
                    let hash = sink.finish(&envelope);
                    Scan::Parsed {
                        envelope: Box::new(envelope),
                        hash,
                    }
                }
                Err(error) => Scan::Unreadable(error),
            }
        };
        self
    }

    /// The shell the answer to a `Create` made, as pass 1 read it. `None` for any other answer,
    /// a fault, or one that could not be read.
    pub fn created_shell(&self) -> Option<CreatedShell> {
        if !matches!(self.request.pending, Pending::ShellOpened { .. }) || self.status >= 400 {
            return None;
        }
        let Scan::Parsed { envelope, .. } = &self.scan else {
            return None;
        };
        let Operation::ShellCreated(created) = envelope.classify() else {
            return None;
        };
        Some(CreatedShell {
            shell_id: created.shell_id?,
            resource_uri: created
                .resource_uri
                .or_else(|| self.request.resource_uri.clone()),
            client_session_id: self.request.client_session_id.clone(),
            from_request: false,
        })
    }

    /// Whether pass 1 has run.
    pub const fn is_scanned(&self) -> bool {
        !matches!(self.scan, Scan::Pending)
    }
}

impl ExchangeObserver {
    /// Pass 2, under the observer's lock. `chunks` are the ones [`ResponseAudit::scan`] read;
    /// without a scan the answer is scanned here first.
    ///
    /// Emits the events of the answer, except those that must not exist unless its effects
    /// were stored, which are returned in [`Audited::after_state`]. A refusal ([`AuditFailure`])
    /// leaves the PowerShell decoder as it was.
    pub fn audit_answer(
        &mut self,
        audit: ResponseAudit,
        chunks: &[Bytes],
    ) -> Result<Audited, AuditFailure> {
        let audit = if audit.is_scanned() {
            audit
        } else {
            audit.scan(chunks)
        };
        let ResponseAudit {
            request,
            status,
            scan,
        } = audit;
        self.release_slot(&request);
        self.audit_seq += 1;
        let mut out = Audited {
            effects: Vec::new(),
            after_state: Vec::new(),
            exchange_meta: ExchangeMeta {
                audit_seq: self.audit_seq,
                ..ExchangeMeta::default()
            },
            shell_kind: request.shell_kind.clone(),
        };
        let (envelope, hash) = match scan {
            Scan::Parsed { envelope, hash } => (Some(envelope), hash),
            Scan::Empty => (None, None),
            Scan::Unreadable(error) => {
                if status >= 400 {
                    // the target's own error page: forwarded, and audited as a rejection
                    self.rejected_request(&request, status, None);
                    return Ok(out);
                }
                tracing::debug!(%error, "The target's answer cannot be parsed");
                return Err(AuditFailure::Unparseable);
            }
            Scan::Pending => return Err(AuditFailure::Unparseable),
        };
        let operation = envelope.as_deref().map(Envelope::classify);

        if let Some(Operation::Fault(fault)) = &operation {
            if matches!(request.pending, Pending::Receive)
                && fault.wsman_code.as_deref() == Some(OPERATION_TIMEOUT_CODE)
            {
                // the routine end of a long poll: counted, not an event
                out.exchange_meta.operation_timeout_faults = 1;
                return Ok(out);
            }
            if matches!(request.pending, Pending::Receive)
                && fault.wsman_code.as_deref() == Some(OPERATION_ABORTED_CODE)
            {
                // the normal end of a session: closing a shell cancels the poll in flight
                tracing::debug!("A Receive was aborted by the target");
                return Ok(out);
            }
            let code = match (&fault.code, &fault.subcode) {
                (Some(c), Some(s)) => Some(format!("{c}/{s}")),
                (c, s) => c.clone().or_else(|| s.clone()),
            };
            self.rejected_request(&request, status, code);
            return Ok(out);
        }
        if status >= 400 {
            self.rejected_request(&request, status, None);
            return Ok(out);
        }

        match (&request.pending, operation) {
            (Pending::ShellOpened { psrp }, Some(Operation::ShellCreated(created))) => {
                let resource_uri = created
                    .resource_uri
                    .clone()
                    .or_else(|| request.resource_uri.clone());
                if let Some(shell_id) = &created.shell_id {
                    out.effects.push(ShellEffect::Register {
                        shell_id: shell_id.clone(),
                        resource_uri: resource_uri.clone(),
                        client_session_id: request.client_session_id.clone(),
                        session: Some(self.subject.session_id),
                    });
                    if let Some(psrp) = psrp {
                        let findings = self.psrp.create(
                            shell_id,
                            resource_uri.as_deref().unwrap_or_default(),
                            negotiated_compression(
                                psrp.compression_type.as_deref(),
                                created.compression_mode.as_deref(),
                            ),
                            psrp.creation_xml.as_deref(),
                            psrp.creation_truncated,
                        );
                        self.emit_findings(Some(shell_id), findings, None);
                    }
                }
                out.shell_kind = resource_uri.as_deref().map(ShellKind::from_resource_uri);
                out.after_state.push(WinRmAuditEvent::ShellOpened {
                    subject: self.subject.clone(),
                    resource_uri: resource_uri.unwrap_or_default(),
                    shell_id: created.shell_id,
                    message_id: request.message_id.clone(),
                });
            }
            (Pending::ShellOpened { .. }, _) => {
                out.after_state.push(self.shell_opened_event(&request));
            }
            (Pending::CommandStarted { kind }, op) => {
                let assigned = match op {
                    Some(Operation::CommandStarted { command_id }) => command_id,
                    _ => None,
                };
                // a client that chose the id has it in its row and its effect already: only
                // the id the target assigned is news
                if request.command_id.is_none()
                    && let Some(command_id) = assigned
                {
                    if let Some(shell_id) = &request.shell_id {
                        out.effects.push(ShellEffect::CommandStarted {
                            shell_id: shell_id.clone(),
                            command_id: command_id.clone(),
                        });
                    }
                    self.emit(WinRmAuditEvent::CommandAccepted {
                        subject: self.subject.clone(),
                        shell_id: request.shell_id.clone(),
                        command_id,
                        message_id: request.message_id.clone().unwrap_or_default(),
                        kind,
                    });
                }
            }
            (
                Pending::Send {
                    streams,
                    stream_count,
                    encoded_bytes,
                    end,
                },
                _,
            ) => {
                self.emit(WinRmAuditEvent::InputSent {
                    subject: self.subject.clone(),
                    shell_id: request.shell_id.clone(),
                    command_id: request.command_id.clone(),
                    streams: streams.clone(),
                    stream_count: *stream_count,
                    encoded_bytes: *encoded_bytes,
                    end: *end,
                });
            }
            (Pending::Delete, _) => {
                if let Some(shell_id) = &request.shell_id {
                    out.effects.push(ShellEffect::Delete {
                        shell_id: shell_id.clone(),
                    });
                    self.forget_shell(shell_id);
                }
            }
            (Pending::Receive, Some(Operation::ReceiveResponse(response))) => {
                if let (Some(envelope), Some(shell_id)) = (&envelope, request.shell_id.as_deref())
                    && request
                        .shell_kind
                        .as_ref()
                        .is_some_and(ShellKind::is_powershell)
                    && response.streams_total > 0
                {
                    let replay = self.feed_answer(
                        &request,
                        shell_id,
                        envelope,
                        hash.as_ref(),
                        chunks,
                        &mut out.exchange_meta,
                    )?;
                    if replay {
                        // what it says was audited and recorded with the first copy
                        return Ok(out);
                    }
                }
                let state = match &response.state {
                    Some(CommandState::Done) => Some("Done".to_owned()),
                    Some(CommandState::Other(s)) => {
                        Some(s.rsplit('/').next().unwrap_or(s).to_owned())
                    }
                    _ => None,
                };
                if let Some(state) = state.filter(|s| s != "Running" && s != "Pending") {
                    if let (Some(shell_id), Some(command_id)) = (
                        request.shell_id.as_deref(),
                        response.command_id.as_ref().or(request.command_id.as_ref()),
                    ) {
                        out.effects.push(ShellEffect::CommandEnded {
                            shell_id: shell_id.to_owned(),
                            command_id: command_id.clone(),
                        });
                    }
                    self.emit(WinRmAuditEvent::CommandFinished {
                        subject: self.subject.clone(),
                        shell_id: request.shell_id.clone(),
                        command_id: response.command_id.or_else(|| request.command_id.clone()),
                        exit_code: response.exit_code.and_then(|c| i32::try_from(c).ok()),
                        state: Some(format!("{STATE_URI_PREFIX}{state}")),
                    });
                }
            }
            _ => {}
        }
        Ok(out)
    }

    /// Pass 2 of a PowerShell `Receive` answer: the streams go to the decoder, unless the
    /// answer repeats the last one recorded for the command. Returns whether it did.
    fn feed_answer(
        &mut self,
        request: &RequestInfo,
        shell_id: &str,
        envelope: &Envelope,
        hash: Option<&AnswerHash>,
        chunks: &[Bytes],
        meta: &mut ExchangeMeta,
    ) -> Result<bool, AuditFailure> {
        let command = request.command_id.as_deref();
        let message_id = request.message_id.as_deref();
        if let (Some(hash), Some(message_id)) = (hash, message_id)
            && self.replay.is_replay(
                shell_id,
                command,
                message_id,
                envelope.header.relates_to.as_deref(),
                hash,
            )
        {
            tracing::info!(
                shell = shell_id,
                message_id,
                "A repeated Receive was answered with the answer audited before"
            );
            meta.replay_of = Some(message_id.to_owned());
            meta.terminal_covered = true;
            return Ok(true);
        }
        let mut feed = self.psrp.answer(
            shell_id,
            request.resource_uri.as_deref().unwrap_or_default(),
        );
        let fed = parse_envelope_chunks(chunks, &self.limits, Some(&mut feed));
        if fed.is_err() {
            // The first pass read the same bytes: this does not happen. The decoder has taken
            // part of the answer, so its direction starts over.
            drop(feed);
            self.psrp.reset(shell_id, PsrpDirection::ServerToClient);
            return Err(AuditFailure::Unparseable);
        }
        let outcome = feed.finish();
        self.emit_findings(Some(shell_id), outcome.findings, None);
        meta.terminal_covered = outcome.covered;
        meta.ring_dropped = outcome.repeated;
        if outcome.covered
            && let (Some(hash), Some(message_id)) = (hash, message_id)
        {
            self.replay.set(shell_id, command, message_id, *hash);
        }
        Ok(false)
    }

    /// The target rejected the request. A `Send` or `Command` it did not take leaves the
    /// decoder of the client's messages ahead of the target, so that direction starts over.
    fn rejected_request(&mut self, request: &RequestInfo, status: u16, fault: Option<String>) {
        if matches!(
            request.pending,
            Pending::Send { .. } | Pending::CommandStarted { .. }
        ) {
            self.undelivered(request);
        }
        self.rejected(request, status, fault);
    }

    /// The answer was not released to the client. The shell state is not touched: the decoder
    /// holds nothing of the answer, so nothing is reset, and the shell stays usable. A command
    /// that was forwarded was audited when it was read.
    pub fn answer_refused(&mut self, request: &RequestInfo, refusal: &AnswerRefusal) {
        self.release_slot(request);
        self.emit(WinRmAuditEvent::ResponseRefused {
            subject: self.subject.clone(),
            action: request.action.clone(),
            shell_id: request.shell_id.clone(),
            message_id: request.message_id.clone(),
            status: refusal.status,
            held_bytes: refusal.held_bytes as u64,
            reason: refusal.why.name(),
            shell_kind: shell_kind_name(request.shell_kind.as_ref()),
            before_headers: refusal.before_headers,
            keepalives_forwarded: refusal.keepalives_forwarded,
        });
    }

    /// A shell is gone, or was never opened: what the decoder and the replay guard hold for it
    /// goes too.
    pub fn forget_shell(&mut self, shell_id: &str) {
        self.psrp.delete(shell_id);
        self.replay.forget(shell_id);
    }
}
