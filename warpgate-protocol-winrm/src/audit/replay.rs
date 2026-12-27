//! Telling a repeated answer from a new one.
//!
//! A PowerShell shell answers an identical `Receive` with the same output again, and clients
//! repeat a `Receive` when an answer did not reach them (a reset connection). The terminal
//! recording and the audit events must hold that output once.
//!
//! [`AnswerHash`] is a digest of everything the audit takes from an answer: the name, command,
//! end flag and full text of every `rsp:Stream`, in document order, then the command state and
//! the exit code. [`ReplayGuard`] remembers, for the last answer of each (shell, command) that
//! reached the terminal recording completely, the `MessageID` of the request and that digest.
//!
//! What it can cover: an answer to a request with the same `MessageID`, whose `RelatesTo` names
//! that `MessageID` and whose content is identical to the one recorded. A new answer is never
//! taken for a repeat: a different content, a different command or a different `MessageID`
//! (also one a client chose to reuse) is audited as usual. What it cannot cover: an answer
//! whose content was cut for the digest, an answer that the terminal recording did not take
//! completely, and a repeat that reaches a different process, which has no memory of the first
//! answer. The seen-message ring of the PowerShell decoder is the second line for the first two.

use std::collections::{HashMap, VecDeque};

use sha2::{Digest, Sha256};
use warpgate_winrm_soap::{Envelope, StreamMeta, StreamSink};

use crate::psrp::MAX_SHELLS;

/// Commands remembered per shell; the least recently used one goes first.
pub(super) const MAX_COMMANDS_PER_SHELL: usize = 64;

/// SHA-256 over the content of an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(Default))]
pub struct AnswerHash([u8; 32]);

fn field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn optional(hasher: &mut Sha256, text: Option<&str>) {
    match text {
        Some(text) => {
            hasher.update([1u8]);
            field(hasher, text.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

/// Hashes the streams of an answer while the parser walks it, and keeps no text.
#[derive(Default)]
pub(super) struct HashingSink {
    hasher: Sha256,
    /// A stream was cut at the parser's limit: the digest does not cover the answer
    cut: bool,
}

impl StreamSink for HashingSink {
    fn stream(&mut self, meta: &StreamMeta<'_>, text: &str) {
        self.cut |= meta.truncated;
        optional(&mut self.hasher, meta.name);
        optional(&mut self.hasher, meta.command_id);
        self.hasher.update([u8::from(meta.end)]);
        field(&mut self.hasher, text.as_bytes());
    }
}

impl HashingSink {
    /// The digest of the answer, or `None` when a stream was cut.
    pub(super) fn finish(mut self, envelope: &Envelope) -> Option<AnswerHash> {
        if self.cut {
            return None;
        }
        let state = envelope.body.command_state.as_ref();
        optional(
            &mut self.hasher,
            state.and_then(|s| s.command_id.as_deref()),
        );
        optional(&mut self.hasher, state.and_then(|s| s.state.as_deref()));
        optional(&mut self.hasher, state.and_then(|s| s.exit_code.as_deref()));
        Some(AnswerHash(self.hasher.finalize().into()))
    }
}

/// The `MessageID` is kept as a digest: a header value can be a kilobyte long.
fn message_digest(message_id: &str) -> [u8; 32] {
    Sha256::digest(message_id.as_bytes()).into()
}

#[derive(Clone, Copy)]
struct Slot {
    message_id: [u8; 32],
    answer: AnswerHash,
}

#[derive(Default)]
struct ShellSlots {
    /// By command id; `None` is the pool-level `Receive`
    slots: HashMap<Option<String>, Slot>,
    /// Least recently used first
    order: VecDeque<Option<String>>,
}

/// The last fully recorded answer of each (shell, command).
#[derive(Default)]
pub(super) struct ReplayGuard {
    shells: HashMap<String, ShellSlots>,
    /// Least recently used first
    order: VecDeque<String>,
}

fn normalise(shell_id: &str) -> String {
    shell_id.trim().to_ascii_uppercase()
}

impl ReplayGuard {
    /// Whether the answer repeats the one recorded for (`shell_id`, `command_id`): the request
    /// has the `MessageID` it had, the answer names that request in `RelatesTo`, and the
    /// content is identical.
    pub(super) fn is_replay(
        &self,
        shell_id: &str,
        command_id: Option<&str>,
        message_id: &str,
        relates_to: Option<&str>,
        answer: &AnswerHash,
    ) -> bool {
        if relates_to != Some(message_id) {
            return false;
        }
        self.shells
            .get(&normalise(shell_id))
            .and_then(|shell| shell.slots.get(&command_id.map(str::to_owned)))
            .is_some_and(|slot| {
                slot.message_id == message_digest(message_id) && slot.answer == *answer
            })
    }

    /// Remembers the answer of (`shell_id`, `command_id`) to the request `message_id`.
    pub(super) fn set(
        &mut self,
        shell_id: &str,
        command_id: Option<&str>,
        message_id: &str,
        answer: AnswerHash,
    ) {
        let shell_key = normalise(shell_id);
        self.order.retain(|k| *k != shell_key);
        self.order.push_back(shell_key.clone());
        while self.order.len() > MAX_SHELLS {
            if let Some(oldest) = self.order.pop_front() {
                self.shells.remove(&oldest);
            }
        }
        let shell = self.shells.entry(shell_key).or_default();
        let command = command_id.map(str::to_owned);
        shell.order.retain(|k| *k != command);
        shell.order.push_back(command.clone());
        shell.slots.insert(
            command,
            Slot {
                message_id: message_digest(message_id),
                answer,
            },
        );
        while shell.order.len() > MAX_COMMANDS_PER_SHELL {
            if let Some(oldest) = shell.order.pop_front() {
                shell.slots.remove(&oldest);
            }
        }
    }

    /// The shell is gone.
    pub(super) fn forget(&mut self, shell_id: &str) {
        let key = normalise(shell_id);
        self.shells.remove(&key);
        self.order.retain(|k| *k != key);
    }

    #[cfg(test)]
    pub(super) fn commands(&self, shell_id: &str) -> usize {
        self.shells
            .get(&normalise(shell_id))
            .map_or(0, |shell| shell.slots.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(n: u8) -> AnswerHash {
        AnswerHash([n; 32])
    }

    fn envelope() -> Envelope {
        Envelope::default()
    }

    fn digest(streams: &[(&str, Option<&str>, bool, &str)], cut: bool) -> Option<AnswerHash> {
        let mut sink = HashingSink::default();
        for (name, command_id, end, text) in streams {
            sink.stream(
                &StreamMeta {
                    name: Some(name),
                    command_id: *command_id,
                    end: *end,
                    truncated: cut,
                },
                text,
            );
        }
        sink.finish(&envelope())
    }

    #[test]
    fn the_digest_covers_every_field_of_every_stream() {
        let base = digest(&[("stdout", Some("C"), false, "text")], false);
        assert!(base.is_some());
        assert_eq!(base, digest(&[("stdout", Some("C"), false, "text")], false));
        for other in [
            digest(&[("stderr", Some("C"), false, "text")], false),
            digest(&[("stdout", Some("D"), false, "text")], false),
            digest(&[("stdout", None, false, "text")], false),
            digest(&[("stdout", Some("C"), true, "text")], false),
            digest(&[("stdout", Some("C"), false, "texts")], false),
            digest(&[], false),
        ] {
            assert_ne!(other, base);
        }
    }

    #[test]
    fn no_concatenation_of_streams_gives_the_digest_of_another() {
        let one = digest(
            &[("stdout", None, false, "ab"), ("stdout", None, false, "c")],
            false,
        );
        let other = digest(
            &[("stdout", None, false, "a"), ("stdout", None, false, "bc")],
            false,
        );
        let joined = digest(&[("stdout", None, false, "abc")], false);
        assert_ne!(one, other);
        assert_ne!(one, joined);
        assert_ne!(other, joined);
    }

    #[test]
    fn an_answer_with_a_cut_stream_has_no_digest() {
        assert_eq!(digest(&[("stdout", None, false, "text")], true), None);
    }

    #[test]
    fn the_command_state_is_part_of_the_digest() {
        let state = |exit: &str| {
            let xml = format!(
                concat!(
                    r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" "#,
                    r#"xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">"#,
                    "<s:Header/><s:Body><rsp:ReceiveResponse>",
                    r#"<rsp:CommandState CommandId="C" State="x/Done"><rsp:ExitCode>{}</rsp:ExitCode>"#,
                    "</rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>"
                ),
                exit
            );
            let envelope = warpgate_winrm_soap::parse_envelope(
                xml.as_bytes(),
                &warpgate_winrm_soap::Limits::default(),
            )
            .unwrap();
            HashingSink::default().finish(&envelope)
        };
        assert_eq!(state("0"), state("0"));
        assert_ne!(state("0"), state("1"));
    }

    #[test]
    fn an_identical_answer_to_the_same_request_is_a_replay() {
        let mut guard = ReplayGuard::default();
        guard.set("S1", Some("C1"), "uuid:1", hash(1));
        assert!(guard.is_replay("s1", Some("C1"), "uuid:1", Some("uuid:1"), &hash(1)));
    }

    #[test]
    fn nothing_but_the_same_request_answered_the_same_way_is_a_replay() {
        let mut guard = ReplayGuard::default();
        guard.set("S1", Some("C1"), "uuid:1", hash(1));
        // another request id, with the same output
        assert!(!guard.is_replay("S1", Some("C1"), "uuid:2", Some("uuid:2"), &hash(1)));
        // the same request id and another output
        assert!(!guard.is_replay("S1", Some("C1"), "uuid:1", Some("uuid:1"), &hash(2)));
        // an answer that does not name the request
        assert!(!guard.is_replay("S1", Some("C1"), "uuid:1", Some("uuid:9"), &hash(1)));
        assert!(!guard.is_replay("S1", Some("C1"), "uuid:1", None, &hash(1)));
        // another command, another shell
        assert!(!guard.is_replay("S1", Some("C2"), "uuid:1", Some("uuid:1"), &hash(1)));
        assert!(!guard.is_replay("S1", None, "uuid:1", Some("uuid:1"), &hash(1)));
        assert!(!guard.is_replay("S2", Some("C1"), "uuid:1", Some("uuid:1"), &hash(1)));
    }

    #[test]
    fn each_command_of_a_shell_has_its_own_slot() {
        let mut guard = ReplayGuard::default();
        guard.set("S1", Some("C1"), "uuid:1", hash(1));
        guard.set("S1", None, "uuid:2", hash(2));
        guard.set("S1", Some("C2"), "uuid:3", hash(3));
        assert!(guard.is_replay("S1", Some("C1"), "uuid:1", Some("uuid:1"), &hash(1)));
        assert!(guard.is_replay("S1", None, "uuid:2", Some("uuid:2"), &hash(2)));
        assert!(guard.is_replay("S1", Some("C2"), "uuid:3", Some("uuid:3"), &hash(3)));
    }

    #[test]
    fn a_slot_holds_the_last_answer_only() {
        let mut guard = ReplayGuard::default();
        guard.set("S1", Some("C1"), "uuid:1", hash(1));
        guard.set("S1", Some("C1"), "uuid:2", hash(2));
        assert!(!guard.is_replay("S1", Some("C1"), "uuid:1", Some("uuid:1"), &hash(1)));
        assert!(guard.is_replay("S1", Some("C1"), "uuid:2", Some("uuid:2"), &hash(2)));
    }

    #[test]
    fn the_least_recently_used_command_goes_first() {
        let mut guard = ReplayGuard::default();
        for n in 0..=MAX_COMMANDS_PER_SHELL {
            guard.set("S1", Some(&format!("C{n}")), "uuid:1", hash(1));
        }
        assert_eq!(guard.commands("S1"), MAX_COMMANDS_PER_SHELL);
        assert!(!guard.is_replay("S1", Some("C0"), "uuid:1", Some("uuid:1"), &hash(1)));
        assert!(guard.is_replay("S1", Some("C1"), "uuid:1", Some("uuid:1"), &hash(1)));
    }

    #[test]
    fn the_least_recently_used_shell_goes_first() {
        let mut guard = ReplayGuard::default();
        for n in 0..=MAX_SHELLS {
            guard.set(&format!("S{n}"), None, "uuid:1", hash(1));
        }
        assert!(!guard.is_replay("S0", None, "uuid:1", Some("uuid:1"), &hash(1)));
        assert!(guard.is_replay("S1", None, "uuid:1", Some("uuid:1"), &hash(1)));
    }

    #[test]
    fn a_deleted_shell_is_forgotten() {
        let mut guard = ReplayGuard::default();
        guard.set("S1", None, "uuid:1", hash(1));
        guard.forget("s1");
        assert!(!guard.is_replay("S1", None, "uuid:1", Some("uuid:1"), &hash(1)));
    }
}
