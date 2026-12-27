//! What the relay needs of the audit, and of the target when a `Create` has to
//! be undone.
//!
//! The relay core is written against these two traits and the value types
//! below, so that it can be driven without an observer, a database or a target.
//! The adapters that implement them for the real observer and the real client
//! live with those; the doubles at the end of this file are what the relay's
//! tests use.

use std::future::Future;

use bytes::Bytes;
use tokio::time::Instant;
use warpgate_core::logging::WinRmAuditEvent;
use warpgate_winrm_soap::ShellKind;

use crate::audit::RequestInfo;
use crate::state::ShellEffect;

/// The shell a `Create` answer made, as far as the first pass over the answer
/// could read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedShell {
    pub shell_id: String,
    pub resource_uri: Option<String>,
    pub client_session_id: Option<String>,
    /// The id is the one the client's request chose, not one the target's answer
    /// reported: the answer was not read, so the target may not have used it. Such
    /// a shell is deleted only when nobody else has it registered.
    pub from_request: bool,
}

/// Why an answer could not be audited.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuditFailure {
    /// The answer is not a document the audit can parse
    #[error("the answer cannot be parsed")]
    Unparseable,
    /// The observer of the session was left poisoned by a panic
    #[error("the audit observer is poisoned")]
    ObserverPoisoned,
    /// The observer was not free before the deadline; nothing was fed to it. When the
    /// answer is that of a `Create`, the shell it made is named, so that it can be undone.
    #[error("the audit observer was busy until the deadline")]
    LockTimeout(Option<CreatedShell>),
}

/// The target-side `Delete` of a shell could not be done.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CompensateFailed {
    #[error("the target did not answer in time")]
    Timeout,
    #[error("the target refused or could not be reached: {0}")]
    Failed(String),
}

/// Why an answer was not released to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    /// The answer is larger than the relay holds
    OverCap,
    Unparseable,
    /// The target failed while the answer was read
    Upstream,
    /// A second document followed the answer
    ExtraMessage,
    /// The client stopped reading
    ClientStalled,
    /// The shell state could not be stored
    State,
    /// The recording could not be written
    Recording,
    /// No memory was available for the answer in time
    PermitTimeout,
}

impl RefusalReason {
    /// The name the event field and the log carry.
    pub const fn name(self) -> &'static str {
        match self {
            Self::OverCap => "over_cap",
            Self::Unparseable => "unparseable",
            Self::Upstream => "upstream",
            Self::ExtraMessage => "extra_message",
            Self::ClientStalled => "client_stalled",
            Self::State => "state",
            Self::Recording => "recording",
            Self::PermitTimeout => "permit_timeout",
        }
    }
}

/// An answer that was not released, with what is known about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub why: RefusalReason,
    pub held_bytes: usize,
    /// The target's HTTP status, when known
    pub status: Option<u16>,
    /// The refusal came before the response headers were sent
    pub before_headers: bool,
    /// Keepalive documents already forwarded for the answer
    pub keepalives_forwarded: u32,
}

/// What the audit knows about one exchange besides its events: the recording
/// and the log carry it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExchangeMeta {
    /// The position of the answer's audit in its session
    pub audit_seq: u64,
    /// The `MessageID` of the audited answer this one repeats; the content
    /// events were not emitted again
    pub replay_of: Option<String>,
    /// The `MaxEnvelopeSize` the request was forwarded with, when it was lowered
    pub forwarded_max_envelope_size: Option<u32>,
    pub keepalives_forwarded: u32,
    pub keepalives_dropped: u32,
    /// Objects the seen-object ring could not remember
    pub ring_dropped: u32,
    /// Every stream of the answer reached the terminal recording
    pub terminal_covered: bool,
    /// The routine `OperationTimeout` fault ended this long poll
    pub operation_timeout_faults: u32,
}

/// The result of auditing one answer.
#[derive(Clone, Debug)]
pub struct Audited {
    /// What the answer changed about shells; stored before the answer is released
    pub effects: Vec<ShellEffect>,
    /// Events that must not exist unless `effects` were stored (the opening of
    /// a shell)
    pub after_state: Vec<WinRmAuditEvent>,
    pub exchange_meta: ExchangeMeta,
    /// The kind of shell the answer belongs to, when it is known
    pub shell_kind: Option<ShellKind>,
}

/// The audit of one session's answers, as the relay uses it.
pub trait AuditPort: Send + Sync {
    /// What `audit` needs to remember of the request.
    type Ticket: Send;

    /// Takes the request's [`RequestInfo`] and the answer's status.
    fn begin(&self, info: &RequestInfo, status: u16) -> Result<Self::Ticket, AuditFailure>;

    /// Audits the answer held in `chunks`: it is parsed and hashed outside the
    /// observer's lock; the wait for the lock ends at `deadline`, and once it is
    /// held the audit runs to its end. Emits the events once, except
    /// `after_state`, and returns the effects.
    fn audit(
        &self,
        ticket: Self::Ticket,
        chunks: &[Bytes],
        deadline: Instant,
    ) -> impl Future<Output = Result<Audited, AuditFailure>> + Send;

    /// The answer was not released: the request is closed without one. Resets
    /// no decoder.
    fn refused(&self, info: &RequestInfo, refusal: Refusal);

    /// The client or the session went away while the answer was still being
    /// read, before anything of it was audited: the request is closed without
    /// an answer and without an event. Resets no decoder.
    fn missing(&self, info: &RequestInfo);

    /// A shell whose `Create` was audited was undone: what the audit holds for it goes.
    fn forget_shell(&self, _shell_id: &str) {}

    /// The shell that the answer held in `chunks` made, read without the observer, for an answer
    /// that is not going to be audited (the session ended, the answer failed): the shell it made
    /// is deleted all the same. `None` for any other answer, a fault, or one that cannot be read.
    fn created_in(&self, _ticket: Self::Ticket, _chunks: &[Bytes]) -> Option<CreatedShell> {
        None
    }
}

/// Deletes a shell on the target: what undoes a `Create` whose answer was not
/// committed. One instance serves a session.
pub trait CompensatePort: Send + Sync {
    fn delete_shell(
        &self,
        shell_id: &str,
        resource_uri: Option<&str>,
        client_session_id: Option<&str>,
    ) -> impl Future<Output = Result<(), CompensateFailed>> + Send;
}

/// Stand-ins for the relay's tests.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) mod doubles {
    #![cfg_attr(
        not(test),
        allow(dead_code, reason = "the fuzz build uses only what the relay needs")
    )]

    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::*;

    fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// One call of [`AuditDouble`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum AuditCall {
        Begin {
            shell_id: Option<String>,
            status: u16,
        },
        Audit {
            ticket: u32,
            bytes: usize,
        },
        Refused(Refusal),
        Missing {
            shell_id: Option<String>,
        },
    }

    /// Answers `audit` from a queue (an empty result when it is empty) and
    /// remembers every call.
    #[derive(Default)]
    pub struct AuditDouble {
        calls: Mutex<Vec<AuditCall>>,
        results: Mutex<VecDeque<Result<Audited, AuditFailure>>>,
        begin_failure: Mutex<Option<AuditFailure>>,
    }

    impl AuditDouble {
        pub fn push_result(&self, result: Result<Audited, AuditFailure>) {
            locked(&self.results).push_back(result);
        }

        pub fn fail_begin(&self, failure: AuditFailure) {
            *locked(&self.begin_failure) = Some(failure);
        }

        pub fn calls(&self) -> Vec<AuditCall> {
            locked(&self.calls).clone()
        }
    }

    impl AuditPort for AuditDouble {
        type Ticket = u32;

        fn begin(&self, info: &RequestInfo, status: u16) -> Result<u32, AuditFailure> {
            let mut calls = locked(&self.calls);
            calls.push(AuditCall::Begin {
                shell_id: info.shell_id.clone(),
                status,
            });
            if let Some(failure) = locked(&self.begin_failure).clone() {
                return Err(failure);
            }
            let begun = calls
                .iter()
                .filter(|call| matches!(call, AuditCall::Begin { .. }))
                .count();
            Ok(u32::try_from(begun).unwrap_or(u32::MAX))
        }

        async fn audit(
            &self,
            ticket: u32,
            chunks: &[Bytes],
            _deadline: Instant,
        ) -> Result<Audited, AuditFailure> {
            locked(&self.calls).push(AuditCall::Audit {
                ticket,
                bytes: chunks.iter().map(Bytes::len).sum(),
            });
            locked(&self.results).pop_front().unwrap_or_else(|| {
                Ok(Audited {
                    effects: Vec::new(),
                    after_state: Vec::new(),
                    exchange_meta: ExchangeMeta::default(),
                    shell_kind: None,
                })
            })
        }

        fn refused(&self, _info: &RequestInfo, refusal: Refusal) {
            locked(&self.calls).push(AuditCall::Refused(refusal));
        }

        fn created_in(&self, _ticket: u32, _chunks: &[Bytes]) -> Option<CreatedShell> {
            // what the next audit would have made of the answer
            locked(&self.results)
                .front()
                .and_then(|result| result.as_ref().ok())
                .and_then(|audited| {
                    audited.effects.iter().find_map(|effect| match effect {
                        ShellEffect::Register {
                            shell_id,
                            resource_uri,
                            client_session_id,
                            ..
                        } => Some(CreatedShell {
                            shell_id: shell_id.clone(),
                            resource_uri: resource_uri.clone(),
                            client_session_id: client_session_id.clone(),
                            from_request: false,
                        }),
                        _ => None,
                    })
                })
        }

        fn missing(&self, info: &RequestInfo) {
            locked(&self.calls).push(AuditCall::Missing {
                shell_id: info.shell_id.clone(),
            });
        }
    }

    /// One `Delete` the relay asked [`CompensateDouble`] for.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DeleteCall {
        pub shell_id: String,
        pub resource_uri: Option<String>,
        pub client_session_id: Option<String>,
    }

    /// Records the `Delete`s asked of the target and answers each from a queue
    /// (success when it is empty).
    #[derive(Default)]
    pub struct CompensateDouble {
        calls: Mutex<Vec<DeleteCall>>,
        results: Mutex<VecDeque<Result<(), CompensateFailed>>>,
    }

    impl CompensateDouble {
        pub fn push_result(&self, result: Result<(), CompensateFailed>) {
            locked(&self.results).push_back(result);
        }

        pub fn calls(&self) -> Vec<DeleteCall> {
            locked(&self.calls).clone()
        }
    }

    impl CompensatePort for CompensateDouble {
        async fn delete_shell(
            &self,
            shell_id: &str,
            resource_uri: Option<&str>,
            client_session_id: Option<&str>,
        ) -> Result<(), CompensateFailed> {
            locked(&self.calls).push(DeleteCall {
                shell_id: shell_id.to_owned(),
                resource_uri: resource_uri.map(str::to_owned),
                client_session_id: client_session_id.map(str::to_owned),
            });
            locked(&self.results).pop_front().unwrap_or(Ok(()))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::doubles::{AuditCall, AuditDouble, CompensateDouble, DeleteCall};
    use super::*;

    #[allow(clippy::field_reassign_with_default)]
    fn info(shell_id: &str) -> RequestInfo {
        let mut info = RequestInfo::default();
        info.shell_id = Some(shell_id.into());
        info
    }

    fn refusal(why: RefusalReason) -> Refusal {
        Refusal {
            why,
            held_bytes: 10,
            status: Some(200),
            before_headers: false,
            keepalives_forwarded: 2,
        }
    }

    #[test]
    fn the_refusal_names_are_those_of_the_events() {
        let names: Vec<_> = [
            RefusalReason::OverCap,
            RefusalReason::Unparseable,
            RefusalReason::Upstream,
            RefusalReason::ExtraMessage,
            RefusalReason::ClientStalled,
            RefusalReason::State,
            RefusalReason::Recording,
            RefusalReason::PermitTimeout,
        ]
        .into_iter()
        .map(RefusalReason::name)
        .collect();
        assert_eq!(
            names,
            [
                "over_cap",
                "unparseable",
                "upstream",
                "extra_message",
                "client_stalled",
                "state",
                "recording",
                "permit_timeout"
            ]
        );
    }

    #[test]
    fn the_exchange_meta_starts_empty() {
        let meta = ExchangeMeta::default();
        assert_eq!(meta.audit_seq, 0);
        assert_eq!(meta.replay_of, None);
        assert_eq!(meta.forwarded_max_envelope_size, None);
        assert!(!meta.terminal_covered);
        assert_eq!(
            (
                meta.keepalives_forwarded,
                meta.keepalives_dropped,
                meta.ring_dropped,
                meta.operation_timeout_faults
            ),
            (0, 0, 0, 0)
        );
    }

    #[tokio::test]
    async fn the_audit_double_records_the_calls_and_replays_its_script() {
        let double = AuditDouble::default();
        let scripted = Audited {
            effects: vec![ShellEffect::Delete {
                shell_id: "S".into(),
            }],
            after_state: Vec::new(),
            exchange_meta: ExchangeMeta {
                audit_seq: 7,
                ..ExchangeMeta::default()
            },
            shell_kind: Some(ShellKind::WinRsCmd),
        };
        double.push_result(Ok(scripted));
        double.push_result(Err(AuditFailure::LockTimeout(None)));

        let first = double.begin(&info("S"), 200).unwrap();
        let chunks = [Bytes::from_static(b"abc"), Bytes::from_static(b"de")];
        let audited = double
            .audit(first, &chunks, Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(audited.exchange_meta.audit_seq, 7);
        assert_eq!(audited.effects.len(), 1);

        let second = double.begin(&info("T"), 500).unwrap();
        let failed = double.audit(second, &[], Instant::now()).await.map(|_| ());
        assert_eq!(failed, Err(AuditFailure::LockTimeout(None)));

        // the queue ran dry: an answer without effects
        let third = double.begin(&info("U"), 200).unwrap();
        let empty = double.audit(third, &[], Instant::now()).await.unwrap();
        assert!(empty.effects.is_empty() && empty.after_state.is_empty());

        double.refused(&info("U"), refusal(RefusalReason::State));
        double.missing(&info("V"));
        assert_eq!(
            double.calls(),
            vec![
                AuditCall::Begin {
                    shell_id: Some("S".into()),
                    status: 200
                },
                AuditCall::Audit {
                    ticket: 1,
                    bytes: 5
                },
                AuditCall::Begin {
                    shell_id: Some("T".into()),
                    status: 500
                },
                AuditCall::Audit {
                    ticket: 2,
                    bytes: 0
                },
                AuditCall::Begin {
                    shell_id: Some("U".into()),
                    status: 200
                },
                AuditCall::Audit {
                    ticket: 3,
                    bytes: 0
                },
                AuditCall::Refused(refusal(RefusalReason::State)),
                AuditCall::Missing {
                    shell_id: Some("V".into())
                },
            ]
        );
    }

    #[test]
    fn the_audit_double_can_refuse_to_begin() {
        let double = AuditDouble::default();
        double.fail_begin(AuditFailure::ObserverPoisoned);
        assert_eq!(
            double.begin(&info("S"), 200),
            Err(AuditFailure::ObserverPoisoned)
        );
        assert_eq!(double.calls().len(), 1);
    }

    #[tokio::test]
    async fn the_compensation_double_records_the_deletes() {
        let double = CompensateDouble::default();
        double.push_result(Err(CompensateFailed::Timeout));
        assert_eq!(
            double
                .delete_shell("S1", Some("uri"), Some("uuid:client"))
                .await,
            Err(CompensateFailed::Timeout)
        );
        assert_eq!(double.delete_shell("S2", None, None).await, Ok(()));
        assert_eq!(
            double.calls(),
            vec![
                DeleteCall {
                    shell_id: "S1".into(),
                    resource_uri: Some("uri".into()),
                    client_session_id: Some("uuid:client".into()),
                },
                DeleteCall {
                    shell_id: "S2".into(),
                    resource_uri: None,
                    client_session_id: None,
                },
            ]
        );
    }
}
