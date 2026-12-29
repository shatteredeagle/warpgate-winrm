//! PowerShell remoting (PSRP) decoding for the audit observer and the terminal recording.
//!
//! One [`warpgate_winrm_psrp::Session`] per PowerShell shell, fed with the payloads of the
//! WS-Man exchanges in wire order: `creationXml` and command `Arguments` (never compressed),
//! `Send` streams (client to server) and `Receive` streams (server to client). What comes out is
//! a list of [`Finding`]s for the audit log and terminal text for the recording.
//!
//! What the target sends never fails forwarding: a problem there degrades to a one-time
//! [`Finding::Note`], and the raw exchange recording, which does not depend on this module, keeps
//! everything. What the client sends is decoded fail closed: anything the decoder skips, resets,
//! cuts or cannot interpret is a [`Finding::Undecodable`] (or [`Finding::ContinuationUnknown`]),
//! and the request that carries it is refused. Memory is bounded per shell (fragment, decompression and parser caps below) and
//! across the shells of a session ([`MAX_SHELLS`], [`MAX_PENDING_TERMINAL_BYTES`]). Terminal text
//! is never dropped silently: the caller flushes it to the recorder (which waits for storage)
//! before the next exchange is observed, and text past the bounds is replaced by a visible marker.

use std::collections::{HashMap, HashSet};

use warpgate_db_entities::Parameters::WinRmCommandText;
use warpgate_winrm_psrp::fragment::{DropReason, FragmentLimits};
use warpgate_winrm_psrp::{
    Body, Compression, Direction, Event, MessageType, PayloadKind, PipelineStateKind, Problem,
    Session, SessionConfig,
};
use warpgate_winrm_soap::{StreamFacts, StreamMeta, StreamSink};

use crate::audit::{bound_command_text, sha256_hex};
use crate::redact;

/// PowerShell shells decoded at the same time by one observer. A request that would need one more
/// is refused before it reaches the target (see [`PsrpShells::reserve`]), so that no PowerShell
/// shell is ever used without being decoded.
pub const MAX_SHELLS: usize = 64;
/// Bytes of partial messages that the shells of one observer hold together. When a feed leaves
/// more than this, the direction that was fed is reset and the shell says so.
pub const MAX_FRAGMENT_BYTES_PER_SESSION: usize = 16 * 1024 * 1024;
/// Terminal text held back for the recorder before it is written. The recorder drains it after
/// every exchange, so this only matters when the storage is slow.
pub const MAX_PENDING_TERMINAL_BYTES: usize = 8 * 1024 * 1024;
/// Terminal text sent to the recording of one shell. After this a notice replaces the rest.
pub const MAX_TERMINAL_BYTES_PER_SHELL: usize = 64 * 1024 * 1024;
/// Messages being assembled at once per direction of a shell. PowerShell sends one object at a
/// time and interleaves at most the pipelines that run in parallel in one pool; the real captures
/// (`tests/psrp_bounds.rs`) never have more than 2 open.
pub const MAX_OPEN_OBJECTS: usize = 4;
/// Bytes of one message kept for decoding. Real messages are far smaller (the 20000 output rows
/// of the load test are 20000 messages of under 1 KiB), except what carries a file or a long
/// script: Windows PowerShell 5.1 `Copy-Item -ToSession` sends the whole file as the argument of
/// one CREATE_PIPELINE message (base64 inside CLIXML, so a file of 3 MB is a message of about
/// 4 MiB), and a script of 4000 lines is 393 KiB. A longer message is decoded from its first
/// 4 MiB and flagged as cut (its length and hash are still those of the whole), and a cut
/// message that carries a command is refused.
///
/// The memory this allows is bounded in three steps: one decoder holds at most
/// [`MAX_OPEN_OBJECTS`] partial messages per direction (16 MiB), all the shells of one session
/// together hold at most [`MAX_FRAGMENT_BYTES_PER_SESSION`] (a feed that leaves more is refused
/// and the direction is reset), and one request decodes at most [`MAX_REQUEST_WORK_BYTES`].
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Bytes of payload (decoded and decompressed together) that the audit decodes for the client
/// direction of one request. The request is decoded on a thread of the runtime that serves
/// everything else, so what one request can make it do is bounded; a request over it is refused.
pub const MAX_REQUEST_WORK_BYTES: usize = 8 * 1024 * 1024;
/// Pipelines whose error records are counted at the same time in one shell.
const MAX_TRACKED_PIPELINES: usize = 256;
/// Longest pipeline failure text in an audit event.
const MAX_ERROR_CHARS: usize = 1024;

/// Why a request of a client is refused instead of audited with a gap (fail closed): what the
/// decoder skipped, reset or could not read is text that the target may run.
const WHY_CUT: &str =
    "a PowerShell payload of the request was cut by the audit limits, it cannot be audited whole";
/// A single message over [`MAX_MESSAGE_BYTES`]. The text is in docs/winrm/03-operations-and-limits.md.
pub const WHY_TOO_BIG: &str = "a PowerShell message of the request (a script or the arguments of one command) is larger than 4 MiB, the most that Warpgate audits in one piece; run the script from a file on the target or send the data in smaller pieces";
const WHY_STREAMS: &str =
    "the request carries more PowerShell streams than the audit keeps, it cannot be audited whole";
const WHY_BASE64: &str =
    "a PowerShell payload of the request is not valid base64, it cannot be audited";
const WHY_DECOMPRESS: &str =
    "a PowerShell payload of the request could not be decompressed, it cannot be audited";
const WHY_FRAGMENTS: &str = "PowerShell message fragments of the request were dropped (restarted, out of order, too many or too short), it cannot be audited";
const WHY_POISONED: &str = "PowerShell data of the request is corrupt, it cannot be audited";
const WHY_CHANNELS: &str = "PowerShell data of the request arrived while a large message of another command or stream of the same shell was still being sent, it cannot be audited; send the large scripts or data of one shell one after the other (wait for a running upload, for example -AsJob with a big script, before starting the next command)";
const WHY_WORK: &str =
    "the PowerShell payloads of the request are more than the audit decodes for one request";
pub const WHY_HELD: &str = "too many large messages are in progress in this session: the PowerShell messages being sent are larger together than the audit holds for a session (16 MiB), the request cannot be audited; send large scripts or data one after the other";
const WHY_UNPARSED: &str =
    "a PowerShell pipeline of the request could not be read, it cannot be audited";
const WHY_NO_PIPELINE: &str =
    "the Command carries no PowerShell pipeline that the audit could read";
const WHY_CREATION: &str = "the creationXml or connectXml of the PowerShell shell carries a message that is not part of opening a runspace pool, it cannot be audited";

/// The failure message of a pipeline as it is audited: the target's text quotes the script (an
/// error record shows the line that failed), so it is shown under the same setting as the
/// command text, and bounded.
fn audited_error(policy: WinRmCommandText, message: &str) -> String {
    redact::present(policy, message)
        .chars()
        .take(MAX_ERROR_CHARS)
        .collect()
}

const NOTE_BASE64: &str = "PowerShell data was not valid base64, part of this shell is not audited";
const NOTE_DECOMPRESS: &str =
    "PowerShell data could not be decompressed, part of this shell is not audited";
const NOTE_TOO_LARGE: &str =
    "PowerShell data was larger than the audit limit, part of this shell is not audited";
const NOTE_FRAGMENTS: &str = "PowerShell message fragments were dropped (orphaned, out of order or too many), part of this shell is not audited";
const NOTE_LOST: &str = "a PowerShell response was not seen (the connection failed or the client left), part of this shell is not audited";
const NOTE_POISONED: &str =
    "PowerShell data is corrupt, auditing of this direction of the shell stopped";
const NOTE_MIDWAY: &str = "this shell was not seen being created by this node, it may have started on another node, its PowerShell traffic may be incomplete";
const TERMINAL_CUT_MARKER: &str = "\r\n[Warpgate: terminal output was cut here because recording could not keep up, see the exchange recording]\r\n";
const NOTE_REPEATED: &str =
    "PowerShell output that the target sent twice was dropped the second time";
const NOTE_SESSION_FRAGMENTS: &str = "too many large PowerShell messages were in progress in this session (more than the audit holds, 16 MiB), part of this shell is not audited";
const NOTE_COMMAND_TEXT_CUT: &str = "the command text of a PowerShell Command request was longer than the audit reads, the pipeline in its payload is audited whole";
const NOTE_TOO_MANY_STREAMS: &str = "a request or response carried more PowerShell streams than the audit keeps, part of this shell is not audited";

/// What the observer turns into audit events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    Command {
        command_id: Option<String>,
        command: String,
        command_truncated: bool,
        /// Characters and hash of the text as it is logged before it is cut (redacted under
        /// `Redacted`), so that no reader can try candidates for a secret against them; `None`
        /// when no text is logged
        command_length: Option<usize>,
        command_sha256: Option<String>,
        payload_length: u64,
        /// Hash of the whole message data, original script included: logged only under
        /// `Full`, since a hash of what was redacted would let a reader test candidates
        payload_sha256: Option<String>,
        script: bool,
    },
    State {
        command_id: Option<String>,
        state: &'static str,
        error: Option<String>,
        error_records: usize,
    },
    Note(&'static str),
    /// A client-to-server fragment that is not the start of its message, for a message this
    /// observer has not seen start (it began on another node, or its start was refused or
    /// lost). The request that carries it must not be forwarded: the audit would miss the
    /// start of the text.
    ContinuationUnknown,
    /// A client-to-server payload that the decoder skipped, reset, cut or could not read: what
    /// the target would run is not (all) known, so the request that carries it is refused. The
    /// text says why.
    Undecodable(&'static str),
    /// The Arguments of a `Command` began a PowerShell message that a later `Send` completes.
    CommandPending,
}

/// Terminal output for the recorder, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalChunk {
    /// A PowerShell shell was seen; a recording starts for it.
    Start {
        shell_id: String,
        resource_uri: String,
        /// The recording does not start where the shell does: this observer joined it after
        /// its creation (another node saw the start, or this one restarted).
        partial: bool,
    },
    Text {
        shell_id: String,
        text: String,
    },
    /// The shell ended; its recording is finished.
    End {
        shell_id: String,
    },
}

struct PsrpShell {
    session: Session,
    errors: HashMap<String, usize>,
    notes: HashSet<&'static str>,
    terminal_bytes: usize,
    terminal_cut: bool,
    /// Something of what the target sent was not decoded: the decoder was reset, a payload was
    /// cut or corrupt, or the shell was joined after its start. Output after that point is not
    /// complete in the terminal recording, and stays so.
    server_gap: bool,
}

pub fn session_config(compression: Compression) -> SessionConfig {
    let mut cfg = SessionConfig {
        compression,
        fragments: FragmentLimits {
            max_message_bytes: MAX_MESSAGE_BYTES,
            max_open_objects: MAX_OPEN_OBJECTS,
            // only a sanity check on the declared length: a fragment is streamed into its
            // message, never held whole
            max_fragment_len: 1024 * 1024,
        },
        max_base64_len: 8 * 1024 * 1024,
        // one payload expands to at most one message: a compressed message cannot grow beyond it
        max_decompressed: MAX_MESSAGE_BYTES,
        ..SessionConfig::default()
    };
    // the text of a message is at most the message (a byte[] argument is one base64 text)
    cfg.clixml.max_total_text = MAX_MESSAGE_BYTES;
    // one string is the whole script, or the base64 of one file
    cfg.clixml.max_string_chars = MAX_MESSAGE_BYTES;
    cfg.clixml.max_nodes = 50_000;
    cfg.render.max_output_chars_per_pipeline = 1024 * 1024;
    cfg.render.max_command_chars = 8 * 1024;
    cfg
}

/// The PowerShell shells of one observer.
#[derive(Default)]
pub struct PsrpShells {
    pending_cut: bool,
    shells: HashMap<String, PsrpShell>,
    /// Slots held for requests in flight, by token: the shell each is for.
    reserved: HashMap<u64, String>,
    next_slot: u64,
    /// Terminal text of the current answer was cut by the queue bound.
    answer_cut: bool,
    pending: Vec<TerminalChunk>,
    pending_bytes: usize,
    command_text: WinRmCommandText,
}

fn key(shell_id: &str) -> String {
    shell_id.trim().to_ascii_uppercase()
}

/// How the shell compresses, from the Create exchange.
pub fn negotiated_compression(request: Option<&str>, response: Option<&str>) -> Compression {
    let wants = request.is_some_and(|c| c.to_ascii_lowercase().contains("xpress"));
    let mode = response.map(str::to_ascii_lowercase);
    match mode.as_deref() {
        Some(m) if m.contains("xpress") && wants => Compression::Xpress,
        Some(m) if m.contains("nocompression") => Compression::None,
        None if !wants => Compression::None,
        // The two sides disagree or the answer was not seen: decide per payload.
        _ => Compression::Auto,
    }
}

impl PsrpShells {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_command_text(&mut self, policy: WinRmCommandText) {
        self.command_text = policy;
    }

    /// Terminal output produced since the last call.
    pub fn take_terminal(&mut self) -> Vec<TerminalChunk> {
        self.pending_bytes = 0;
        self.pending_cut = false;
        std::mem::take(&mut self.pending)
    }

    pub fn is_tracked(&self, shell_id: &str) -> bool {
        self.shells.contains_key(&key(shell_id))
    }

    /// A shell was created. Starts decoding and feeds its `creationXml`.
    pub fn create(
        &mut self,
        shell_id: &str,
        resource_uri: &str,
        compression: Compression,
        creation_xml: Option<&str>,
        creation_truncated: bool,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        if !self.open(shell_id, resource_uri, compression, &mut findings, false) {
            return findings;
        }
        if let Some(text) = creation_xml {
            self.feed(
                shell_id,
                Direction::ClientToServer,
                PayloadKind::Plain,
                "",
                text,
                creation_truncated,
                &mut findings,
            );
        }
        findings
    }

    /// The `Arguments` of a `Command` request (a CREATE_PIPELINE message). `command_id` is the
    /// id the client chose for the command: its message may continue in a `Send` for that id.
    pub fn command(
        &mut self,
        shell_id: &str,
        resource_uri: &str,
        command_id: Option<&str>,
        arguments: &[String],
        truncated: bool,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        if !self.open(
            shell_id,
            resource_uri,
            Compression::Auto,
            &mut findings,
            true,
        ) {
            return findings;
        }
        let channel = channel_of(command_id, Some("stdin"));
        self.set_budget(shell_id, true);
        for argument in arguments {
            self.feed(
                shell_id,
                Direction::ClientToServer,
                PayloadKind::Plain,
                &channel,
                argument,
                truncated,
                &mut findings,
            );
        }
        self.set_budget(shell_id, false);
        if !findings
            .iter()
            .any(|f| matches!(f, Finding::Command { .. } | Finding::Undecodable(_)))
            && self.shells.get(&key(shell_id)).is_some_and(|shell| {
                shell.session.incomplete_objects(Direction::ClientToServer) > 0
            })
        {
            findings.push(Finding::CommandPending);
        }
        findings
    }

    /// The streams of a `Send` request or a `Receive` response.
    pub fn streams(
        &mut self,
        shell_id: &str,
        resource_uri: &str,
        dir: Direction,
        streams: &[StreamFacts],
        streams_total: usize,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        if !self.open(
            shell_id,
            resource_uri,
            Compression::Auto,
            &mut findings,
            true,
        ) {
            return findings;
        }
        let client = dir == Direction::ClientToServer;
        if streams_total > streams.len() {
            if client {
                self.refuse(shell_id, WHY_STREAMS, &mut findings);
            } else {
                self.note(shell_id, NOTE_TOO_MANY_STREAMS, &mut findings);
                self.reset(shell_id, dir);
            }
        }
        if client {
            self.set_budget(shell_id, true);
        }
        for stream in streams {
            let channel = if client {
                channel_of(stream.command_id.as_deref(), stream.name.as_deref())
            } else {
                String::new()
            };
            match stream.data.as_deref() {
                Some(data) if !data.is_empty() => {
                    self.feed(
                        shell_id,
                        dir,
                        PayloadKind::Stream,
                        &channel,
                        data,
                        stream.data_truncated,
                        &mut findings,
                    );
                }
                Some(_) => {}
                None if stream.data_len > 0 => {
                    if client {
                        self.refuse(shell_id, WHY_CUT, &mut findings);
                    } else {
                        self.note(shell_id, NOTE_TOO_LARGE, &mut findings);
                        self.reset(shell_id, dir);
                    }
                }
                None => {}
            }
        }
        if client {
            self.set_budget(shell_id, false);
        }
        findings
    }

    /// A response of the shell was not seen (connection failed, response too large to keep).
    pub fn lost(&mut self, shell_id: &str, dir: Direction) -> Vec<Finding> {
        let mut findings = Vec::new();
        if self.is_tracked(shell_id) {
            self.note(shell_id, NOTE_LOST, &mut findings);
            self.reset(shell_id, dir);
        }
        findings
    }

    /// The shell was deleted: its decoder is dropped and its recording ends.
    pub fn delete(&mut self, shell_id: &str) {
        let k = key(shell_id);
        if self.shells.remove(&k).is_some() {
            self.push_chunk(TerminalChunk::End { shell_id: k });
        }
    }

    /// The client ended or abandoned the command (`Signal`): what it had sent of a message that
    /// is still open is dropped.
    pub fn end_command(&mut self, shell_id: &str, command_id: &str) {
        if let Some(shell) = self.shells.get_mut(&key(shell_id)) {
            shell.session.reset_command(command_id);
        }
    }

    /// Says (once per shell) that the text of a `Command` request was cut where it is not
    /// audited.
    pub fn command_text_cut(&mut self, shell_id: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        self.note(shell_id, NOTE_COMMAND_TEXT_CUT, &mut findings);
        findings
    }

    pub(crate) fn reset(&mut self, shell_id: &str, dir: Direction) {
        if let Some(shell) = self.shells.get_mut(&key(shell_id)) {
            shell.session.reset(dir);
            if dir == Direction::ServerToClient {
                shell.server_gap = true;
            }
        }
    }

    /// Makes sure the shell has a decoder. `late`: the shell is being used without its Create
    /// having been seen by this observer.
    fn open(
        &mut self,
        shell_id: &str,
        resource_uri: &str,
        compression: Compression,
        findings: &mut Vec<Finding>,
        late: bool,
    ) -> bool {
        let k = key(shell_id);
        if self.shells.contains_key(&k) {
            return true;
        }
        if self.shells.len() >= MAX_SHELLS {
            // The requests that name a shell hold a slot (`reserve`), so this is not reached by
            // traffic that went through the observer; the shell stays undecoded rather than
            // evicting another.
            tracing::error!(
                shells = self.shells.len(),
                "A PowerShell shell was not decoded: the observer is at its shell limit"
            );
            return false;
        }
        let mut shell = PsrpShell {
            session: Session::new(session_config(compression)),
            errors: HashMap::new(),
            notes: HashSet::new(),
            terminal_bytes: 0,
            terminal_cut: false,
            server_gap: late,
        };
        if late {
            shell.notes.insert(NOTE_MIDWAY);
            findings.push(Finding::Note(NOTE_MIDWAY));
        }
        self.shells.insert(k.clone(), shell);
        self.push_chunk(TerminalChunk::Start {
            shell_id: k,
            resource_uri: resource_uri.to_owned(),
            partial: late,
        });
        true
    }

    fn note(&mut self, shell_id: &str, note: &'static str, findings: &mut Vec<Finding>) {
        if let Some(shell) = self.shells.get_mut(&key(shell_id))
            && shell.notes.insert(note)
        {
            findings.push(Finding::Note(note));
        }
    }

    /// Bounds the payload work of what is fed to the client direction of the shell next.
    fn set_budget(&mut self, shell_id: &str, on: bool) {
        if let Some(shell) = self.shells.get_mut(&key(shell_id)) {
            shell
                .session
                .set_work_budget(on.then_some(MAX_REQUEST_WORK_BYTES));
        }
    }

    /// The request is refused for `why`: the first reason is kept, and the partial messages of
    /// the client direction are dropped (the request does not reach the target).
    fn refuse(&mut self, shell_id: &str, why: &'static str, findings: &mut Vec<Finding>) {
        if !findings
            .iter()
            .any(|f| matches!(f, Finding::Undecodable(_)))
        {
            findings.push(Finding::Undecodable(why));
        }
        self.reset(shell_id, Direction::ClientToServer);
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the independent parts of one decoded message"
    )]
    fn feed(
        &mut self,
        shell_id: &str,
        dir: Direction,
        kind: PayloadKind,
        channel: &str,
        b64: &str,
        truncated: bool,
        findings: &mut Vec<Finding>,
    ) {
        let k = key(shell_id);
        let client = dir == Direction::ClientToServer;
        if truncated {
            // The text was cut at the parser's cap: what follows would be misread.
            if client {
                self.refuse(shell_id, WHY_CUT, findings);
            } else {
                self.note(shell_id, NOTE_TOO_LARGE, findings);
                self.reset(shell_id, dir);
            }
            return;
        }
        let policy = self.command_text;
        let Some(shell) = self.shells.get_mut(&k) else {
            return;
        };
        let events = shell.session.feed_base64_on(dir, kind, channel, b64);
        let mut out_text = String::new();
        // set by what the client sent that the audit cannot take
        let mut refusal: Option<&'static str> = None;
        for event in events {
            match event {
                Event::Terminal(text) => {
                    if shell.terminal_bytes >= MAX_TERMINAL_BYTES_PER_SHELL {
                        if !shell.terminal_cut {
                            shell.terminal_cut = true;
                            out_text.push_str(
                                "\r\n[Warpgate: the rest of this shell's output is not shown here, see the exchange recording]\r\n",
                            );
                        }
                    } else {
                        shell.terminal_bytes += text.len();
                        out_text.push_str(&text);
                    }
                }
                // checked first: a message cut at the size limit does not parse, and the reason
                // that helps the user is the size
                Event::Message(m)
                    if m.direction == Direction::ClientToServer
                        && m.message.truncated
                        && matches!(
                            m.message.message_type,
                            MessageType::CreatePipeline | MessageType::GetCommandMetadata
                        ) =>
                {
                    refusal.get_or_insert(WHY_TOO_BIG);
                }
                Event::Message(m) => match (&m.body, m.direction) {
                    (
                        Body::CreatePipeline(request) | Body::GetCommandMetadata(request),
                        Direction::ClientToServer,
                    ) => {
                        if let Some(why) = request.undecodable {
                            refusal.get_or_insert(why);
                        } else if request.truncated || m.truncated {
                            refusal.get_or_insert(WHY_CUT);
                        } else {
                            let full = request.command_text();
                            // redacted before it is cut, so that a secret cannot be split by
                            // the bound
                            let shown = redact::present(policy, &full);
                            let (command, cut) = bound_command_text(&shown);
                            // length and hash are of the text that is logged: the hash of a
                            // redacted text's original would let a reader test candidates
                            let identified = !matches!(policy, WinRmCommandText::Off);
                            findings.push(Finding::Command {
                                command_id: Some(m.message.pid.to_string()),
                                command,
                                command_truncated: cut,
                                command_length: identified.then(|| shown.chars().count()),
                                command_sha256: identified.then(|| sha256_hex(shown.as_bytes())),
                                payload_length: m.message.payload_len,
                                // the hash of the message holds the original script: it is
                                // logged only where the text itself is
                                payload_sha256: matches!(policy, WinRmCommandText::Full)
                                    .then(|| hex(&m.message.payload_sha256)),
                                script: request.statements.iter().flatten().any(|c| c.is_script),
                            });
                        }
                    }
                    (Body::Unparsed(_), Direction::ClientToServer)
                        if matches!(
                            m.message.message_type,
                            MessageType::CreatePipeline | MessageType::GetCommandMetadata
                        ) =>
                    {
                        refusal.get_or_insert(WHY_UNPARSED);
                    }
                    (Body::Error(_), Direction::ServerToClient) => {
                        if shell.errors.len() >= MAX_TRACKED_PIPELINES {
                            shell.errors.clear();
                        }
                        *shell.errors.entry(m.message.pid.to_string()).or_default() += 1;
                    }
                    (Body::PipelineState { state, reason }, Direction::ServerToClient) => {
                        let id = m.message.pid.to_string();
                        let error_records = if state.is_final() {
                            shell.errors.remove(&id).unwrap_or(0)
                        } else {
                            shell.errors.get(&id).copied().unwrap_or(0)
                        };
                        let name = match state {
                            PipelineStateKind::Other(_) => "Other",
                            s => s.name(),
                        };
                        findings.push(Finding::State {
                            command_id: Some(id),
                            state: name,
                            // the failure text quotes what ran: it follows the policy of the
                            // command text
                            error: reason.as_ref().and_then(|r| match policy {
                                WinRmCommandText::Off => None,
                                p => Some(audited_error(p, &r.message)),
                            }),
                            error_records,
                        });
                    }
                    _ => {}
                },
                Event::Problem {
                    problem: Problem::FragmentDropped(DropReason::Orphan),
                    direction: Direction::ClientToServer,
                } => {
                    // not a gap of the audit: the request is refused, so the text never
                    // reaches the target (once per feed is enough)
                    if !findings.contains(&Finding::ContinuationUnknown) {
                        findings.push(Finding::ContinuationUnknown);
                    }
                }
                Event::Problem {
                    problem,
                    direction: Direction::ClientToServer,
                } => {
                    refusal.get_or_insert_with(|| client_reason(&problem));
                }
                Event::Problem { problem, direction } => {
                    if direction == Direction::ServerToClient && problem != Problem::Repeated {
                        shell.server_gap = true;
                    }
                    let note = match problem {
                        Problem::Repeated => NOTE_REPEATED,
                        Problem::Base64 => NOTE_BASE64,
                        Problem::PayloadTooLarge | Problem::WorkBudget => NOTE_TOO_LARGE,
                        Problem::Decompress(_) => NOTE_DECOMPRESS,
                        Problem::FragmentDropped(_) | Problem::ChannelConflict => NOTE_FRAGMENTS,
                        Problem::Poisoned(_) => NOTE_POISONED,
                    };
                    if shell.notes.insert(note) {
                        findings.push(Finding::Note(note));
                        out_text.push_str(&format!("\r\n[Warpgate: {note}]\r\n"));
                    }
                }
            }
        }
        if !out_text.is_empty() {
            self.push_chunk(TerminalChunk::Text {
                shell_id: k,
                text: out_text,
            });
        }
        if let Some(why) = refusal {
            self.refuse(shell_id, why, findings);
        }
        self.limit_fragments(shell_id, dir, findings);
    }

    /// Keeps what the shells hold of messages in progress, all together, within
    /// [`MAX_FRAGMENT_BYTES_PER_SESSION`]: the direction that was just fed is reset when it is over.
    fn limit_fragments(&mut self, shell_id: &str, dir: Direction, findings: &mut Vec<Finding>) {
        let held: usize = self.shells.values().map(|s| s.session.held_bytes()).sum();
        if held > MAX_FRAGMENT_BYTES_PER_SESSION {
            if dir == Direction::ClientToServer {
                self.refuse(shell_id, WHY_HELD, findings);
            } else {
                self.note(shell_id, NOTE_SESSION_FRAGMENTS, findings);
                self.reset(shell_id, dir);
            }
        }
    }

    /// Holds a slot of the [`MAX_SHELLS`] for a request that names the PowerShell shell
    /// `shell_id` (a `Create` that chose its id, or any request for a shell). `None` when the
    /// shell would be one too many: the request is refused. A shell that is already decoded or
    /// already has a slot needs no new one. The slot is released by [`Self::release`] when the
    /// answer was audited, refused or lost; a token that is released twice frees nothing more.
    pub fn reserve(&mut self, shell_id: Option<&str>) -> Option<u64> {
        let token = self.next_slot;
        let held = shell_id.map_or_else(|| format!("#{token}"), key);
        let known = self.shells.contains_key(&held) || self.reserved.values().any(|k| *k == held);
        if !known && self.slots_in_use() >= MAX_SHELLS {
            return None;
        }
        self.next_slot += 1;
        self.reserved.insert(token, held);
        Some(token)
    }

    /// Gives back the slot of `token`.
    pub fn release(&mut self, token: u64) {
        self.reserved.remove(&token);
    }

    /// Shells that are decoded or have a slot held for them.
    pub fn slots_in_use(&self) -> usize {
        let reserved: HashSet<&String> = self.reserved.values().collect();
        self.shells.len()
            + reserved
                .into_iter()
                .filter(|k| !self.shells.contains_key(*k))
                .count()
    }

    /// Starts decoding the streams of one answer of a PowerShell shell, which the sink then
    /// receives in document order. [`AnswerFeed::finish`] reports what came of it.
    pub fn answer<'a>(&'a mut self, shell_id: &'a str, resource_uri: &str) -> AnswerFeed<'a> {
        self.answer_cut = false;
        let mut findings = Vec::new();
        let open = self.open(
            shell_id,
            resource_uri,
            Compression::Auto,
            &mut findings,
            true,
        );
        let repeated = self
            .shells
            .get(&key(shell_id))
            .map_or(0, |shell| shell.session.repeated_messages());
        AnswerFeed {
            shells: self,
            shell_id,
            findings,
            open,
            repeated_before: repeated,
        }
    }

    fn push_chunk(&mut self, chunk: TerminalChunk) {
        let size = match &chunk {
            TerminalChunk::Text { text, .. } => text.len(),
            _ => 0,
        };
        if size > 0 && self.pending_bytes + size > MAX_PENDING_TERMINAL_BYTES {
            // The caller flushes before every exchange, so this is one exchange that decoded
            // more than the bound: say so in the recording instead of cutting it silently.
            tracing::warn!("The WinRM terminal recording queue is full, cutting PowerShell output");
            self.answer_cut = true;
            if !self.pending_cut {
                self.pending_cut = true;
                if let TerminalChunk::Text { shell_id, .. } = chunk {
                    self.pending.push(TerminalChunk::Text {
                        shell_id,
                        text: TERMINAL_CUT_MARKER.to_owned(),
                    });
                }
            }
            return;
        }
        self.pending_bytes += size;
        self.pending.push(chunk);
    }
}

/// What decoding the streams of one answer produced.
#[derive(Debug, Default)]
pub struct AnswerOutcome {
    pub findings: Vec<Finding>,
    /// Every stream reached the decoder, nothing of this shell was missed before or during the
    /// answer, no note was raised for it, and the terminal text was not cut: the terminal
    /// recording holds the output of the answer completely.
    pub covered: bool,
    /// Messages of the answer that the shell had decoded before and dropped.
    pub repeated: u32,
}

/// The streams of one answer, fed to the decoder of its shell as the parser finds them.
pub struct AnswerFeed<'a> {
    shells: &'a mut PsrpShells,
    shell_id: &'a str,
    findings: Vec<Finding>,
    /// The shell has a decoder
    open: bool,
    repeated_before: u64,
}

impl StreamSink for AnswerFeed<'_> {
    fn stream(&mut self, meta: &StreamMeta<'_>, text: &str) {
        if !self.open || text.is_empty() {
            return;
        }
        self.shells.feed(
            self.shell_id,
            Direction::ServerToClient,
            PayloadKind::Stream,
            "",
            text,
            meta.truncated,
            &mut self.findings,
        );
    }
}

impl AnswerFeed<'_> {
    /// Ends the answer.
    pub fn finish(self) -> AnswerOutcome {
        let shell = self.shells.shells.get(&key(self.shell_id));
        let repeated = shell
            .map_or(0, |shell| shell.session.repeated_messages())
            .saturating_sub(self.repeated_before);
        let covered = self.open
            && repeated == 0
            && !self.shells.answer_cut
            && shell.is_some_and(|shell| !shell.server_gap && !shell.terminal_cut);
        AnswerOutcome {
            findings: self.findings,
            covered,
            repeated: u32::try_from(repeated).unwrap_or(u32::MAX),
        }
    }
}

/// The channel of the client direction that data for `command_id` and the stream `stream` goes
/// to: PowerShell defragments per command (none: the runspace pool) and per stream.
fn channel_of(command_id: Option<&str>, stream: Option<&str>) -> String {
    format!(
        "{}/{}",
        command_id.unwrap_or_default().trim().to_ascii_lowercase(),
        stream.unwrap_or_default().trim().to_ascii_lowercase()
    )
}

const fn client_reason(problem: &Problem) -> &'static str {
    match problem {
        Problem::Base64 => WHY_BASE64,
        Problem::PayloadTooLarge => WHY_CUT,
        Problem::Decompress(_) => WHY_DECOMPRESS,
        Problem::FragmentDropped(_) | Problem::Repeated => WHY_FRAGMENTS,
        Problem::Poisoned(_) => WHY_POISONED,
        Problem::ChannelConflict => WHY_CHANNELS,
        Problem::WorkBudget => WHY_WORK,
    }
}

/// Whether the `creationXml` of a PowerShell shell Create holds only what opens a runspace pool
/// (`SESSION_CAPABILITY`, `INIT_RUNSPACEPOOL`, or `CONNECT_RUNSPACEPOOL`) and nothing that
/// could run a command or that the audit cannot read. The reason when it does not. Decided when
/// the request is read, before it reaches the target.
pub fn check_creation(creation_xml: &str, truncated: bool) -> Option<&'static str> {
    if truncated {
        return Some(WHY_CUT);
    }
    let mut cfg = session_config(Compression::None);
    cfg.render_terminal = false;
    cfg.seen_objects = 0;
    let mut session = Session::new(cfg);
    session.set_work_budget(Some(MAX_REQUEST_WORK_BYTES));
    for event in session.feed_base64_on(
        Direction::ClientToServer,
        PayloadKind::Plain,
        "",
        creation_xml,
    ) {
        match event {
            Event::Problem { problem, .. } => return Some(client_reason(&problem)),
            Event::Message(m) => {
                if !matches!(
                    m.message.message_type,
                    MessageType::SessionCapability
                        | MessageType::InitRunspacePool
                        | MessageType::ConnectRunspacePool
                ) {
                    return Some(WHY_CREATION);
                }
            }
            Event::Terminal(_) => {}
        }
    }
    (session.incomplete_objects(Direction::ClientToServer) > 0).then_some(WHY_FRAGMENTS)
}

/// The reason a request must be refused, from what its client-to-server payloads produced.
pub fn refusal_of(findings: &[Finding]) -> Option<&'static str> {
    findings.iter().find_map(|f| match f {
        Finding::Undecodable(why) => Some(*why),
        _ => None,
    })
}

/// The reason for a `Command` that carried no pipeline at all.
pub const NO_PIPELINE: &str = WHY_NO_PIPELINE;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_follows_what_the_two_sides_agreed() {
        use Compression as C;
        assert_eq!(
            negotiated_compression(Some("xpress"), Some("XpressCompression")),
            C::Xpress
        );
        assert_eq!(
            negotiated_compression(Some("xpress"), Some("NoCompression")),
            C::None
        );
        assert_eq!(negotiated_compression(None, Some("NoCompression")), C::None);
        assert_eq!(negotiated_compression(None, None), C::None);
        // the answer was not seen: decide per payload
        assert_eq!(negotiated_compression(Some("xpress"), None), C::Auto);
        // a server that compresses although the client did not ask is not trusted either way
        assert_eq!(
            negotiated_compression(None, Some("XpressCompression")),
            C::Auto
        );
    }

    #[test]
    fn a_slot_is_needed_for_each_shell_up_to_the_cap() {
        let mut shells = PsrpShells::new();
        let tokens: Vec<_> = (0..MAX_SHELLS)
            .map(|i| shells.reserve(Some(&format!("S{i}"))).expect("a free slot"))
            .collect();
        assert_eq!(shells.slots_in_use(), MAX_SHELLS);
        // one more is refused
        assert_eq!(shells.reserve(Some("EXTRA")), None);
        assert_eq!(shells.reserve(None), None);
        // a shell that has a slot needs no second one, whatever its case
        assert!(shells.reserve(Some("s0")).is_some());
        assert_eq!(shells.slots_in_use(), MAX_SHELLS);
        // giving a slot back makes room
        shells.release(tokens[1]);
        assert!(shells.reserve(Some("EXTRA")).is_some());
        assert_eq!(shells.slots_in_use(), MAX_SHELLS);
    }

    #[test]
    fn a_slot_released_twice_frees_one_slot() {
        let mut shells = PsrpShells::new();
        let first = shells.reserve(Some("A")).unwrap();
        for i in 0..MAX_SHELLS - 1 {
            shells.reserve(Some(&format!("S{i}"))).unwrap();
        }
        assert_eq!(shells.reserve(Some("EXTRA")), None);
        shells.release(first);
        shells.release(first);
        assert!(shells.reserve(Some("EXTRA")).is_some());
        assert_eq!(shells.reserve(Some("MORE")), None);
    }

    #[test]
    fn a_decoded_shell_holds_a_slot_after_the_request_is_answered() {
        let mut shells = PsrpShells::new();
        let slot = shells.reserve(Some("A")).unwrap();
        assert!(
            shells
                .create("A", "uri", Compression::Auto, None, false)
                .is_empty()
        );
        shells.release(slot);
        assert!(shells.is_tracked("a"), "ids are case-insensitive");
        assert_eq!(shells.slots_in_use(), 1);
        // a request for the decoded shell needs no new slot, and deleting the shell frees it
        assert!(shells.reserve(Some("A")).is_some());
        shells.delete("A");
        assert_eq!(
            shells.slots_in_use(),
            1,
            "the request in flight still holds it"
        );
    }

    #[test]
    fn no_shell_is_evicted_to_make_room() {
        let mut shells = PsrpShells::new();
        for i in 0..MAX_SHELLS {
            assert!(
                shells
                    .create(&format!("S{i}"), "uri", Compression::Auto, None, false)
                    .is_empty()
            );
        }
        // the decoder itself takes no shell over the cap (requests are refused first)
        shells.create("EXTRA", "uri", Compression::Auto, None, false);
        assert!(!shells.is_tracked("EXTRA"));
        // deleting a shell makes room
        shells.delete("S0");
        assert!(
            shells
                .create("NEXT", "uri", Compression::Auto, None, false)
                .is_empty()
        );
        assert!(shells.is_tracked("next"));
    }

    #[test]
    fn cut_or_corrupt_client_payloads_are_refused_every_time_and_never_panic() {
        let mut shells = PsrpShells::new();
        shells.create("S", "uri", Compression::Auto, None, false);
        let cut = shells.create("S", "uri", Compression::Auto, Some("QUJD"), true);
        assert_eq!(cut, vec![Finding::Undecodable(WHY_CUT)]);
        // not once per shell: every request that carries one is refused
        let again = shells.create("S", "uri", Compression::Auto, Some("QUJD"), true);
        assert_eq!(again, vec![Finding::Undecodable(WHY_CUT)]);
        let junk = shells.command("S", "uri", None, &["!!!not base64!!!".to_owned()], false);
        assert_eq!(junk, vec![Finding::Undecodable(WHY_BASE64)]);
        let junk = shells.command("S", "uri", None, &["!!!not base64!!!".to_owned()], false);
        assert_eq!(junk, vec![Finding::Undecodable(WHY_BASE64)]);
        // a response that was lost resets the direction and says so
        assert_eq!(
            shells.lost("S", Direction::ServerToClient),
            vec![Finding::Note(NOTE_LOST)]
        );
        assert!(shells.lost("S", Direction::ServerToClient).is_empty());
    }

    #[test]
    fn unseen_shells_are_noted_when_first_used() {
        let mut shells = PsrpShells::new();
        let f = shells.command("LATE", "uri", None, &[], false);
        assert_eq!(f, vec![Finding::Note(NOTE_MIDWAY)]);
        assert!(matches!(
            shells.take_terminal().as_slice(),
            [TerminalChunk::Start { partial: true, .. }]
        ));
        shells.delete("late");
        assert!(matches!(
            shells.take_terminal().as_slice(),
            [TerminalChunk::End { .. }]
        ));
    }

    #[test]
    fn a_shell_that_was_created_here_is_not_partial() {
        let mut shells = PsrpShells::new();
        shells.create("S", "uri", Compression::Auto, None, false);
        assert!(matches!(
            shells.take_terminal().as_slice(),
            [TerminalChunk::Start { partial: false, .. }]
        ));
    }

    fn fragment_b64(object: u64, fragment: u64, start: bool, end: bool, data: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(
            warpgate_winrm_psrp::fragment::encode_fragment(object, fragment, start, end, data),
        )
    }

    fn send(shells: &mut PsrpShells, data: String) -> Vec<Finding> {
        let streams = [StreamFacts {
            name: Some("stdin".into()),
            command_id: None,
            data: Some(data),
            ..StreamFacts::default()
        }];
        shells.streams("S", "uri", Direction::ClientToServer, &streams, 1)
    }

    /// The failure text of a pipeline quotes what ran: it follows the policy of the command text.
    #[test]
    fn the_failure_text_of_a_pipeline_follows_the_text_policy() {
        use warpgate_winrm_psrp::fragment::encode_message;
        let state = encode_message(
            1,
            0x0004_1006,
            [0; 16],
            [7; 16],
            r#"<Obj><MS><I32 N="PipelineState">5</I32><Obj N="ExceptionAsErrorRecord"><ToString>Invoke-Foo failed: -Password 'S3cret!' was refused</ToString></Obj></MS></Obj>"#,
        );
        let wire = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(
                warpgate_winrm_psrp::fragment::encode_fragment(3, 0, true, true, &state),
            )
        };
        let error = |policy| {
            let mut shells = PsrpShells::new();
            shells.set_command_text(policy);
            shells.create("S", "uri", Compression::None, None, false);
            let mut findings = Vec::new();
            shells.feed(
                "S",
                Direction::ServerToClient,
                PayloadKind::Stream,
                "",
                &wire,
                false,
                &mut findings,
            );
            findings.into_iter().find_map(|f| match f {
                Finding::State { error, .. } => Some(error),
                _ => None,
            })
        };
        let full = error(WinRmCommandText::Full)
            .expect("a state")
            .expect("a text");
        assert!(full.contains("S3cret!"));
        let redacted = error(WinRmCommandText::Redacted)
            .expect("a state")
            .expect("a text");
        assert!(!redacted.contains("S3cret!"), "{redacted}");
        assert_eq!(error(WinRmCommandText::Off), Some(None));
    }

    #[test]
    fn the_hash_of_a_redacted_command_is_of_the_text_that_is_logged() {
        use warpgate_winrm_psrp::fragment::{encode_fragment, encode_message};
        let message = encode_message(
            2,
            0x0002_1006,
            [1; 16],
            [2; 16],
            r#"<Obj><MS><Obj N="PowerShell"><MS><Obj N="Cmds"><LST><Obj><MS><S N="Cmd">Connect-X</S><Obj N="Args"><LST><Obj><MS><S N="N">Token</S><S N="V">abcdef0123456789</S></MS></Obj></LST></Obj></MS></Obj></LST></Obj></MS></Obj></MS></Obj>"#,
        );
        let wire = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .encode(encode_fragment(1, 0, true, true, &message))
        };
        let run = |policy| {
            let mut shells = PsrpShells::new();
            shells.set_command_text(policy);
            shells.create("S", "uri", Compression::None, None, false);
            shells
                .command("S", "uri", Some("C"), &[wire.clone()], false)
                .into_iter()
                .find_map(|f| match f {
                    Finding::Command {
                        command,
                        command_length,
                        command_sha256,
                        ..
                    } => Some((command, command_length, command_sha256)),
                    _ => None,
                })
                .expect("a command")
        };
        // a parameter sent without a dash is redacted like one with it
        let (command, length, sha) = run(WinRmCommandText::Redacted);
        assert_eq!(command, "Connect-X -Token '[redacted]'");
        assert_eq!(length, Some(command.chars().count()));
        assert_eq!(sha, Some(sha256_hex(command.as_bytes())));
        let (command, _, sha) = run(WinRmCommandText::Full);
        assert_eq!(command, "Connect-X -Token abcdef0123456789");
        assert_eq!(sha, Some(sha256_hex(command.as_bytes())));
        let (_, length, sha) = run(WinRmCommandText::Off);
        assert!(length.is_none() && sha.is_none());
    }

    #[test]
    fn a_continuation_for_an_object_that_did_not_start_here_is_flagged() {
        let mut shells = PsrpShells::new();
        shells.create("S", "uri", Compression::None, None, false);
        let rest = fragment_b64(77, 1, false, true, b"second half");
        assert_eq!(
            send(&mut shells, rest.clone()),
            vec![Finding::ContinuationUnknown]
        );
        // repeated in the same feed or again: still flagged, never a note
        assert_eq!(send(&mut shells, rest), vec![Finding::ContinuationUnknown]);
    }

    #[test]
    fn a_start_of_an_open_object_is_refused_and_the_decoder_starts_over() {
        let mut shells = PsrpShells::new();
        shells.create("S", "uri", Compression::None, None, false);
        let first = fragment_b64(77, 0, true, false, b"first half");
        assert!(send(&mut shells, first.clone()).is_empty());
        // a second start of the same object replaces what the target may hold: refused
        assert_eq!(
            send(&mut shells, first.clone()),
            vec![Finding::Undecodable(WHY_FRAGMENTS)]
        );
        // what was open is dropped with it, so the end of the message is a continuation of
        // nothing, and a message started again is audited
        let rest = fragment_b64(77, 1, false, true, b"second half");
        assert_eq!(send(&mut shells, rest), vec![Finding::ContinuationUnknown]);
        assert!(send(&mut shells, first).is_empty());
    }

    #[test]
    fn what_the_decoder_drops_from_a_client_request_refuses_it() {
        let mut shells = PsrpShells::new();
        shells.create("S", "uri", Compression::None, None, false);
        // a fifth message in progress is dropped by the decoder
        for object in 0..MAX_OPEN_OBJECTS as u64 {
            let start = fragment_b64(object, 0, true, false, b"part");
            assert!(send(&mut shells, start).is_empty());
        }
        let fifth = fragment_b64(99, 0, true, false, b"part");
        assert_eq!(
            send(&mut shells, fifth),
            vec![Finding::Undecodable(WHY_FRAGMENTS)]
        );
        // a fragment that declares more than the decoder accepts poisons the direction
        let mut bad = Vec::new();
        bad.extend_from_slice(&1u64.to_be_bytes());
        bad.extend_from_slice(&0u64.to_be_bytes());
        bad.push(3);
        bad.extend_from_slice(&(2 * 1024 * 1024u32).to_be_bytes());
        let b64 = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(&bad)
        };
        assert_eq!(
            send(&mut shells, b64.clone()),
            vec![Finding::Undecodable(WHY_POISONED)]
        );
        // and the next request is refused too, not skipped without a word
        assert_eq!(
            send(&mut shells, b64),
            vec![Finding::Undecodable(WHY_POISONED)]
        );
    }

    /// What Windows PowerShell 5.1 sends when `Enter-PSSession` (and `Import-PSSession`) ask for
    /// the commands of the prompt: a `Command` whose Arguments are GET_COMMAND_METADATA, not
    /// CREATE_PIPELINE. Captured from a real client.
    const REAL_GET_COMMAND_METADATA: &str =
        include_str!("../tests/fixtures/ps51_get_command_metadata_arguments.b64");

    #[test]
    fn the_command_metadata_request_of_enter_pssession_is_audited_as_get_command() {
        let mut shells = PsrpShells::new();
        shells.create("S", "uri", Compression::None, None, false);
        let findings = shells.command(
            "S",
            "uri",
            Some("C"),
            &[REAL_GET_COMMAND_METADATA.trim().to_owned()],
            false,
        );
        let [
            Finding::Command {
                command, script, ..
            },
        ] = findings.as_slice()
        else {
            panic!("{findings:?}");
        };
        assert!(!script);
        assert!(
            command.starts_with("Get-Command -Name Out-Default,Exit-PSSession -CommandType "),
            "{command}"
        );
        // it is not typed at the prompt, so the recording shows nothing for it
        assert!(
            !text_of_terminal(&mut shells).contains("Get-Command"),
            "a metadata request is not a typed command"
        );
    }

    fn text_of_terminal(shells: &mut PsrpShells) -> String {
        shells
            .take_terminal()
            .into_iter()
            .filter_map(|c| match c {
                TerminalChunk::Text { text, .. } => Some(text),
                _ => None,
            })
            .collect()
    }

    fn metadata_b64(xml: &str) -> String {
        use base64::Engine as _;
        let message =
            warpgate_winrm_psrp::fragment::encode_message(1, 0x0002_100A, [0; 16], [7; 16], xml);
        base64::engine::general_purpose::STANDARD.encode(
            warpgate_winrm_psrp::fragment::encode_fragment(1, 0, true, true, &message),
        )
    }

    #[test]
    fn a_command_metadata_request_that_cannot_be_read_is_refused() {
        let command = |xml: &str| {
            let mut shells = PsrpShells::new();
            shells.create("S", "uri", Compression::None, None, false);
            shells.command("S", "uri", Some("C"), &[metadata_b64(xml)], false)
        };
        let ok = command(
            r#"<Obj RefId="0"><MS><Obj N="Name" RefId="1"><LST><S>Get-Date</S></LST></Obj><Nil N="Namespace" /></MS></Obj>"#,
        );
        assert!(
            matches!(ok.as_slice(), [Finding::Command { command, .. }] if command == "Get-Command -Name Get-Date"),
            "{ok:?}"
        );
        // a name that appears twice: PowerShell and this reader could pick different ones
        let twice = command(r#"<Obj RefId="0"><MS><S N="Name">a</S><S N="name">b</S></MS></Obj>"#);
        assert!(
            matches!(twice.as_slice(), [Finding::Undecodable(_)]),
            "{twice:?}"
        );
        // not an object at all
        let bare = command("<S>Get-Date</S>");
        assert!(
            matches!(bare.as_slice(), [Finding::Undecodable(_)]),
            "{bare:?}"
        );
        // a reference to nothing
        let dangling = command(r#"<Obj RefId="0"><MS><Ref N="Name" RefId="9" /></MS></Obj>"#);
        assert!(
            matches!(dangling.as_slice(), [Finding::Undecodable(_)]),
            "{dangling:?}"
        );
        // two documents
        let two = command(r#"<Obj RefId="0"><MS><S N="Name">a</S></MS></Obj><S>x</S>"#);
        assert!(
            matches!(two.as_slice(), [Finding::Undecodable(_)]),
            "{two:?}"
        );
    }

    #[test]
    fn a_command_that_carries_another_kind_of_message_is_not_audited_as_a_pipeline() {
        use base64::Engine as _;
        // SET_MAX_RUNSPACES in the Arguments of a Command is no pipeline and never completes
        // into one: the audit finds nothing to log, the request path refuses it
        let message = warpgate_winrm_psrp::fragment::encode_message(
            1,
            0x0002_1002,
            [0; 16],
            [7; 16],
            "<I32>3</I32>",
        );
        let b64 = base64::engine::general_purpose::STANDARD.encode(
            warpgate_winrm_psrp::fragment::encode_fragment(1, 0, true, true, &message),
        );
        let mut shells = PsrpShells::new();
        shells.create("S", "uri", Compression::None, None, false);
        let findings = shells.command("S", "uri", Some("C"), &[b64], false);
        assert!(
            !findings
                .iter()
                .any(|f| matches!(f, Finding::Command { .. } | Finding::CommandPending)),
            "{findings:?}"
        );
    }

    #[test]
    fn more_streams_than_the_parser_kept_refuse_the_request() {
        let mut shells = PsrpShells::new();
        shells.create("S", "uri", Compression::None, None, false);
        let streams = [StreamFacts {
            name: Some("stdin".into()),
            data: Some(fragment_b64(1, 0, true, true, b"x")),
            ..StreamFacts::default()
        }];
        let findings = shells.streams("S", "uri", Direction::ClientToServer, &streams, 20_000);
        assert!(findings.contains(&Finding::Undecodable(WHY_STREAMS)));
        // a stream whose text was not kept is refused too
        let dropped = [StreamFacts {
            name: Some("stdin".into()),
            data: None,
            data_len: 10,
            ..StreamFacts::default()
        }];
        let findings = shells.streams("S", "uri", Direction::ClientToServer, &dropped, 1);
        assert_eq!(findings, vec![Finding::Undecodable(WHY_CUT)]);
    }

    #[test]
    fn a_command_without_a_pipeline_it_can_read_has_nothing_pending() {
        let mut shells = PsrpShells::new();
        shells.create("S", "uri", Compression::None, None, false);
        // no arguments: nothing to audit, nothing a later request completes
        assert!(shells.command("S", "uri", Some("C"), &[], false).is_empty());
        // the head of a message: a later Send completes it
        let head = fragment_b64(5, 0, true, false, b"head");
        assert_eq!(
            shells.command("S", "uri", Some("C"), &[head], false),
            vec![Finding::CommandPending]
        );
    }

    #[test]
    fn an_orphan_of_the_server_direction_is_a_note_not_a_refusal() {
        let mut shells = PsrpShells::new();
        shells.create("S", "uri", Compression::None, None, false);
        let streams = [StreamFacts {
            name: Some("stdout".into()),
            command_id: None,
            data: Some(fragment_b64(5, 1, false, true, b"tail")),
            ..StreamFacts::default()
        }];
        let f = shells.streams("S", "uri", Direction::ServerToClient, &streams, 1);
        assert_eq!(f, vec![Finding::Note(NOTE_FRAGMENTS)]);
    }

    #[test]
    fn the_terminal_queue_is_bounded_and_says_so() {
        let mut shells = PsrpShells::new();
        shells.pending_bytes = MAX_PENDING_TERMINAL_BYTES;
        for _ in 0..3 {
            shells.push_chunk(TerminalChunk::Text {
                shell_id: "S".into(),
                text: "x".into(),
            });
        }
        let taken = shells.take_terminal();
        assert!(
            matches!(taken.as_slice(), [TerminalChunk::Text { text, .. }] if text.contains("cut here")),
            "one visible marker instead of the text: {taken:?}"
        );
        // room again after the recorder took it
        shells.push_chunk(TerminalChunk::Text {
            shell_id: "S".into(),
            text: "x".into(),
        });
        assert_eq!(shells.take_terminal().len(), 1);
    }

    /// Messages in progress are held per shell, and all the shells of an observer together hold
    /// at most [`MAX_FRAGMENT_BYTES_PER_SESSION`] of them: the feed that goes over it resets the
    /// direction it fed, and says so.
    #[test]
    fn messages_in_progress_are_held_up_to_a_limit_for_all_the_shells() {
        use warpgate_winrm_psrp::fragment::{encode_fragment, encode_message};
        let mut shells = PsrpShells::new();
        let encode = |bytes: &[u8]| {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(bytes)
        };
        // each shell keeps four messages of 500 KB in progress: about 2 MB
        let blob = encode_message(1, 0x0004_1004, [0; 16], [0; 16], &"a".repeat(500_000));
        let mut notes = 0;
        let mut held_peak = 0;
        for shell in 0..16 {
            let id = format!("S{shell}");
            let _ = shells.create(&id, "uri", Compression::None, None, false);
            for object in 0..4 {
                let mut findings = Vec::new();
                shells.feed(
                    &id,
                    Direction::ServerToClient,
                    PayloadKind::Stream,
                    "",
                    &encode(&encode_fragment(object, 0, true, false, &blob)),
                    false,
                    &mut findings,
                );
                notes += findings
                    .iter()
                    .filter(|f| **f == Finding::Note(NOTE_SESSION_FRAGMENTS))
                    .count();
                let held: usize = shells.shells.values().map(|s| s.session.held_bytes()).sum();
                held_peak = held_peak.max(held);
            }
        }
        assert!(notes >= 1, "no shell was told that the limit was reached");
        assert!(
            held_peak <= MAX_FRAGMENT_BYTES_PER_SESSION + 600_000,
            "{held_peak}"
        );
        // the shell that went over lost what it held in that direction, and its terminal
        // recording is no longer complete
        assert!(shells.shells.values().any(|s| s.server_gap));
    }

    /// `blocks` blocks of Xpress data that each expand to 64 KiB of `a` from 263 bytes: the
    /// ratio of a compression bomb. One literal, then one match of the rest (offset 1) with the
    /// two symbols as one bit codes.
    fn xpress_bomb(blocks: usize) -> Vec<u8> {
        let mut table = [0u8; 256];
        table[97 / 2] |= 1 << 4; // literal 'a' (odd symbol: high nibble)
        table[(256 + 15) / 2] |= 1 << 4; // match of 15 or more, offset 1: symbol 271
        let mut block = vec![0xff, 0xff, (262 & 0xff) as u8, (262 >> 8) as u8];
        block.extend_from_slice(&table);
        // bits 0 then 1, then the length bytes: 255, 65532 + 3 more bytes of `a`
        block.extend_from_slice(&[0x00, 0x40, 0x00, 0x00, 0xff, 0xfc, 0xff]);
        block.repeat(blocks)
    }

    #[test]
    fn the_bomb_helper_expands_to_what_it_says() {
        let d = warpgate_winrm_psrp::xpress::decompress_stream(&xpress_bomb(2), usize::MAX);
        assert_eq!(d.error, None);
        assert_eq!(d.data, vec![b'a'; 2 * 65536]);
    }

    /// A compressed payload may not expand beyond the size of one message.
    #[test]
    fn a_compressed_payload_that_expands_beyond_a_message_is_refused() {
        use base64::Engine as _;
        let blocks_in_a_message = MAX_MESSAGE_BYTES / 65536;
        let feed = |blocks: usize| {
            let mut shells = PsrpShells::new();
            shells.create("S", "uri", Compression::Xpress, None, false);
            let streams = [StreamFacts {
                name: Some("stdin".into()),
                command_id: None,
                data: Some(base64::engine::general_purpose::STANDARD.encode(xpress_bomb(blocks))),
                ..StreamFacts::default()
            }];
            shells.streams("S", "uri", Direction::ClientToServer, &streams, 1)
        };
        // 4 MiB of `a` is no fragment, but it is within what one payload may expand to
        assert_ne!(
            feed(blocks_in_a_message),
            vec![Finding::Undecodable(WHY_DECOMPRESS)]
        );
        // one more block (a request of 17 KiB) is not
        assert_eq!(
            feed(blocks_in_a_message + 1),
            vec![Finding::Undecodable(WHY_DECOMPRESS)]
        );
    }

    /// Partial messages of all the shells of a session together stay within
    /// [`MAX_FRAGMENT_BYTES_PER_SESSION`]: four messages of 4 MB fit, the fifth is refused.
    #[test]
    fn large_messages_in_progress_are_bounded_for_the_session() {
        assert_eq!(MAX_FRAGMENT_BYTES_PER_SESSION, 16 * 1024 * 1024);
        assert!(WHY_HELD.starts_with("too many large messages are in progress in this session"));
        assert!(MAX_MESSAGE_BYTES * 4 <= MAX_FRAGMENT_BYTES_PER_SESSION);
        let mut shells = PsrpShells::new();
        let piece = vec![b'x'; 1_000_000];
        let mut refused_at = None;
        for shell in 0..6 {
            let id = format!("S{shell}");
            let _ = shells.create(&id, "uri", Compression::None, None, false);
            for fragment in 0..4u64 {
                let streams = [StreamFacts {
                    name: Some("stdin".into()),
                    command_id: None,
                    data: Some(fragment_b64(1, fragment, fragment == 0, false, &piece)),
                    ..StreamFacts::default()
                }];
                let findings = shells.streams(&id, "uri", Direction::ClientToServer, &streams, 1);
                if findings == vec![Finding::Undecodable(WHY_HELD)] {
                    refused_at.get_or_insert((shell, fragment));
                    break;
                }
                assert!(findings.is_empty(), "{shell} {fragment}: {findings:?}");
            }
            let held: usize = shells.shells.values().map(|s| s.session.held_bytes()).sum();
            assert!(held <= MAX_FRAGMENT_BYTES_PER_SESSION, "{held}");
        }
        // 4 shells x 4 MB = 16 MB fit in 16 MiB; the next one goes over before it is complete
        assert!(matches!(refused_at, Some((4, _))), "{refused_at:?}");
    }
}

#[cfg(test)]
mod error_text_tests {
    use super::*;

    const MESSAGE: &str =
        "At line:1 char:1\n+ ConvertTo-SecureString 'hunter2' -AsPlainText -Force";

    #[test]
    fn a_pipeline_error_follows_the_command_text_setting() {
        assert_eq!(audited_error(WinRmCommandText::Full, MESSAGE), MESSAGE);
        assert!(!audited_error(WinRmCommandText::Redacted, MESSAGE).contains("hunter2"));
        let off = audited_error(WinRmCommandText::Off, MESSAGE);
        assert!(!off.contains("hunter2") && !off.contains("ConvertTo"));
    }

    #[test]
    fn a_pipeline_error_is_bounded() {
        let long = "x".repeat(MAX_ERROR_CHARS * 2);
        assert_eq!(
            audited_error(WinRmCommandText::Full, &long).chars().count(),
            MAX_ERROR_CHARS
        );
    }
}
