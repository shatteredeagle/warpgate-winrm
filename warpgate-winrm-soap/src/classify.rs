use crate::envelope::{Envelope, StreamFacts, find_selector};
use crate::powershell::{DecodedPowerShell, decode_powershell_command};

const PS_CONFIG_PREFIX: &str = "http://schemas.microsoft.com/powershell/";
const WINRS_CMD: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";

const TRANSFER: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/";
const ENUMERATION: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/";
const SHELL: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/";
const SIGNAL_PREFIX: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/";
const STATE_PREFIX: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/";

/// What a shell resource URI stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellKind {
    /// `http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd`: WinRS (`winrs.exe`, Ansible,
    /// pywinrm `run_cmd`). Commands are plain text.
    WinRsCmd,
    /// `http://schemas.microsoft.com/powershell/<name>`: a PowerShell remoting session
    /// configuration (`Microsoft.PowerShell`, `microsoft.powershell32`, JEA endpoints...). The
    /// payload is PSRP, which this crate does not decode.
    PowerShell { configuration: String },
    /// Anything else (WMI namespaces, other shells, ...).
    Other,
}

impl ShellKind {
    /// Classifies a resource URI. The Microsoft prefixes are matched ASCII case-insensitively
    /// like WinRM does.
    pub fn from_resource_uri(uri: &str) -> Self {
        if uri.eq_ignore_ascii_case(WINRS_CMD) {
            return Self::WinRsCmd;
        }
        if let Some(rest) = strip_prefix_ci(uri, PS_CONFIG_PREFIX) {
            return Self::PowerShell {
                configuration: rest.to_owned(),
            };
        }
        Self::Other
    }

    pub const fn is_powershell(&self) -> bool {
        matches!(self, Self::PowerShell { .. })
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

/// A `Create` request for a shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellCreateInfo {
    pub resource_uri: Option<String>,
    pub kind: ShellKind,
    /// The `ShellId` the client chose for the shell (PowerShell clients do; the target assigns
    /// the id of a WinRS shell, which then names none).
    pub shell_id: Option<String>,
    /// `rsp:InputStreams`
    pub input_streams: Option<String>,
    /// `rsp:OutputStreams`
    pub output_streams: Option<String>,
    /// `creationXml`, an opaque base64 PSRP blob (only for PowerShell resources).
    pub creation_xml: Option<String>,
    pub creation_xml_truncated: bool,
    /// The `WINRS_CODEPAGE` option, if sent.
    pub codepage: Option<String>,
    /// `CompressionType` header of the request (`xpress`): the client asks for payload compression.
    pub compression_type: Option<String>,
}

/// A `Create` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellCreatedInfo {
    pub shell_id: Option<String>,
    pub resource_uri: Option<String>,
    pub kind: ShellKind,
    /// `rsp:CompressionMode` of the response (`XpressCompression`, `NoCompression`).
    pub compression_mode: Option<String>,
}

/// A `Command` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandInfo {
    pub shell_id: Option<String>,
    pub resource_uri: Option<String>,
    pub kind: ShellKind,
    /// `CommandId` attribute chosen by the client (PSRP does this; WinRS leaves it to the server).
    pub command_id: Option<String>,
    /// For WinRS the program (or the whole command line, depending on the client); for PSRP an
    /// optional pipeline id. Cut at `max_command_len`.
    pub command: Option<String>,
    /// For WinRS the arguments; for PSRP the opaque base64 `Arguments` blob.
    pub arguments: Vec<String>,
    /// `command`/`arguments` were cut at `max_command_len`.
    pub truncated: bool,
    /// PSRP: `command` was cut at `max_command_len`; the pipeline is in `arguments`, which that
    /// does not touch.
    pub command_text_cut: bool,
    /// PSRP: `command` and `arguments` are opaque PSRP data, not a command line.
    pub psrp_opaque: bool,
    /// `powershell -EncodedCommand ...` decoded for readability (WinRS only).
    pub decoded_powershell: Option<DecodedPowerShell>,
}

impl CommandInfo {
    /// The command line as one string (command and arguments joined with spaces), WinRS only.
    pub fn command_line(&self) -> Option<String> {
        if self.psrp_opaque {
            return None;
        }
        let mut parts: Vec<&str> = Vec::new();
        parts.extend(self.command.as_deref());
        parts.extend(self.arguments.iter().map(String::as_str));
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" "))
        }
    }
}

/// Stream metadata of a `Send` request (the payload is never kept).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendInfo {
    pub shell_id: Option<String>,
    pub kind: ShellKind,
    pub streams: Vec<StreamFacts>,
    /// Including streams beyond `max_items`.
    pub streams_total: usize,
}

/// A `Receive` request (a long poll).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveInfo {
    pub shell_id: Option<String>,
    pub kind: ShellKind,
    pub command_id: Option<String>,
    /// Requested stream names (`stdout`, `stderr`, `pr`).
    pub streams: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandState {
    Done,
    Running,
    Pending,
    Other(String),
}

/// A `ReceiveResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveResponseInfo {
    pub streams: Vec<StreamFacts>,
    pub streams_total: usize,
    pub command_id: Option<String>,
    pub state: Option<CommandState>,
    /// Only present once the command is `Done`.
    pub exit_code: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalKind {
    Terminate,
    CtrlC,
    CtrlBreak,
    /// Other signal URI, as sent.
    Other(String),
}

/// A `Signal` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalInfo {
    pub shell_id: Option<String>,
    pub command_id: Option<String>,
    pub signal: Option<SignalKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenericOp {
    Create,
    Get,
    Put,
    Enumerate,
    Pull,
    Release,
}

/// Generic WS-Management / WS-Transfer / WS-Enumeration traffic (WMI-style access).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericInfo {
    pub op: GenericOp,
    pub response: bool,
    pub resource_uri: Option<String>,
}

/// A SOAP fault (always a response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultInfo {
    pub code: Option<String>,
    pub subcode: Option<String>,
    pub reason: Option<String>,
    /// URI from `w:FaultDetail`.
    pub detail: Option<String>,
    /// Microsoft `WSManFault/@Code`.
    pub wsman_code: Option<String>,
    pub wsman_message: Option<String>,
}

/// What an envelope is, with the facts an audit event needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// `wsmid:Identify` (request) or its response; no authentication needed on the wire.
    Identify {
        response: bool,
    },
    ShellCreate(ShellCreateInfo),
    ShellCreated(ShellCreatedInfo),
    Command(CommandInfo),
    /// `CommandResponse`, carrying the new command id.
    CommandStarted {
        command_id: Option<String>,
    },
    Send(SendInfo),
    SendResponse,
    Receive(ReceiveInfo),
    ReceiveResponse(ReceiveResponseInfo),
    Signal(SignalInfo),
    SignalResponse,
    /// PowerShell session disconnect (`response` says which direction).
    Disconnect {
        response: bool,
        shell_id: Option<String>,
    },
    Reconnect {
        response: bool,
        shell_id: Option<String>,
    },
    /// PowerShell session connect to an existing, disconnected shell.
    Connect {
        response: bool,
        shell_id: Option<String>,
        /// The base64 PSRP payload of the request (`connectXml`).
        connect_xml: Option<String>,
        connect_xml_truncated: bool,
    },
    /// Shell delete (WS-Transfer `Delete`). Non-shell resources are reported as a Delete too.
    Delete {
        response: bool,
        shell_id: Option<String>,
        resource_uri: Option<String>,
        kind: Option<ShellKind>,
    },
    Generic(GenericInfo),
    Fault(FaultInfo),
    /// Anything not recognised; the action URI is kept (bounded) for the audit log.
    Unknown {
        action: Option<String>,
    },
}

impl Envelope {
    /// Whether this message is a response (a server to client message).
    pub fn is_response(&self) -> bool {
        if self.body.fault.is_some() {
            return true;
        }
        if self.header.relates_to.is_some() {
            return true;
        }
        self.header
            .action
            .as_deref()
            .is_some_and(|a| a.ends_with("Response") || a.ends_with("/fault"))
    }

    /// The shell kind of the header resource URI, if any.
    fn header_kind(&self) -> Option<ShellKind> {
        self.header
            .resource_uri
            .as_deref()
            .map(ShellKind::from_resource_uri)
    }

    /// Classifies the message for auditing. Never fails: unrecognised messages are
    /// [`Operation::Unknown`].
    pub fn classify(&self) -> Operation {
        let h = &self.header;
        let b = &self.body;
        let action = h.action.as_deref();
        let kind = self.header_kind().unwrap_or(ShellKind::Other);

        if let Some(f) = &b.fault {
            return Operation::Fault(FaultInfo {
                code: f.code.clone(),
                subcode: f.subcode.clone(),
                reason: f.reason.clone(),
                detail: f.detail.clone(),
                wsman_code: f.wsman_code.clone(),
                wsman_message: f.wsman_message.clone(),
            });
        }
        if let Some(root) = &b.root
            && root.namespace.as_deref()
                == Some("http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd")
        {
            match root.local.as_str() {
                "Identify" => return Operation::Identify { response: false },
                "IdentifyResponse" => return Operation::Identify { response: true },
                _ => {}
            }
        }
        let Some(action) = action else {
            return Operation::Unknown { action: None };
        };
        if action.ends_with("/fault") {
            return Operation::Fault(FaultInfo {
                code: None,
                subcode: None,
                reason: None,
                detail: None,
                wsman_code: None,
                wsman_message: None,
            });
        }

        let shell_id = h.shell_id().map(str::to_owned);
        if let Some(op) = strip_prefix_ci(action, TRANSFER) {
            return self.classify_transfer(op, &kind, shell_id);
        }
        if let Some(op) = strip_prefix_ci(action, ENUMERATION) {
            let (op, response) = split_response(op);
            let op = match op {
                "Enumerate" => GenericOp::Enumerate,
                "Pull" => GenericOp::Pull,
                "Release" => GenericOp::Release,
                _ => return unknown(action),
            };
            return Operation::Generic(GenericInfo {
                op,
                response,
                resource_uri: h.resource_uri.clone(),
            });
        }
        if let Some(op) = strip_prefix_ci(action, SHELL) {
            return self.classify_shell(op, kind, shell_id);
        }
        unknown(action)
    }

    fn classify_transfer(&self, op: &str, kind: &ShellKind, shell_id: Option<String>) -> Operation {
        let h = &self.header;
        let b = &self.body;
        let (op, response) = split_response(op);
        match (op, response) {
            ("Create", false) if *kind != ShellKind::Other => {
                let shell = b.shell.clone().unwrap_or_default();
                Operation::ShellCreate(ShellCreateInfo {
                    resource_uri: h.resource_uri.clone(),
                    kind: kind.clone(),
                    shell_id: shell.requested_id,
                    input_streams: shell.input_streams,
                    output_streams: shell.output_streams,
                    creation_xml: shell.creation_xml,
                    creation_xml_truncated: shell.creation_xml_truncated,
                    codepage: h.option("WINRS_CODEPAGE").map(str::to_owned),
                    compression_type: h.compression_type.clone(),
                })
            }
            ("Create", true) if b.shell.is_some() => {
                let shell = b.shell.as_ref();
                let created = b.created.as_ref();
                let shell_id = created
                    .and_then(|c| find_selector(&c.selectors, "ShellId"))
                    .map(str::to_owned)
                    .or_else(|| shell.and_then(|s| s.shell_id.clone()));
                let resource_uri = shell
                    .and_then(|s| s.resource_uri.clone())
                    .or_else(|| created.and_then(|c| c.resource_uri.clone()));
                let kind = resource_uri
                    .as_deref()
                    .map_or(ShellKind::Other, ShellKind::from_resource_uri);
                Operation::ShellCreated(ShellCreatedInfo {
                    shell_id,
                    resource_uri,
                    kind,
                    compression_mode: shell.and_then(|s| s.compression_mode.clone()),
                })
            }
            ("Delete", response) => Operation::Delete {
                response,
                shell_id,
                resource_uri: h.resource_uri.clone(),
                kind: self.header_kind(),
            },
            ("Create", response) => generic(GenericOp::Create, response, h.resource_uri.clone()),
            ("Get", response) => generic(GenericOp::Get, response, h.resource_uri.clone()),
            ("Put", response) => generic(GenericOp::Put, response, h.resource_uri.clone()),
            _ => unknown(h.action.as_deref().unwrap_or_default()),
        }
    }

    fn classify_shell(&self, op: &str, kind: ShellKind, shell_id: Option<String>) -> Operation {
        let b = &self.body;
        let (op, response) = split_response(op);
        match (op, response) {
            ("Command", false) => {
                let cl = b.command_line.clone().unwrap_or_default();
                let psrp_opaque = kind.is_powershell();
                let decoded_powershell = if psrp_opaque {
                    None
                } else {
                    cl.command.as_deref().and_then(|c| {
                        decode_powershell_command(
                            c,
                            &cl.arguments,
                            cl.truncated,
                            self.max_decoded_len(),
                        )
                    })
                };
                Operation::Command(CommandInfo {
                    shell_id,
                    resource_uri: self.header.resource_uri.clone(),
                    kind,
                    command_id: cl.command_id,
                    command: cl.command,
                    arguments: cl.arguments,
                    truncated: cl.truncated,
                    command_text_cut: cl.command_text_cut,
                    psrp_opaque,
                    decoded_powershell,
                })
            }
            ("Command", true) => Operation::CommandStarted {
                command_id: b.command_id.clone(),
            },
            ("Send", false) => Operation::Send(SendInfo {
                shell_id,
                kind,
                streams: b.streams.clone(),
                streams_total: b.streams_total,
            }),
            ("Send", true) => Operation::SendResponse,
            ("Receive", false) => Operation::Receive(ReceiveInfo {
                shell_id,
                kind,
                command_id: b.desired_streams.iter().find_map(|d| d.command_id.clone()),
                streams: b
                    .desired_streams
                    .iter()
                    .flat_map(|d| d.names.split_whitespace())
                    .map(str::to_owned)
                    .collect(),
            }),
            ("Receive", true) => {
                let cs = b.command_state.as_ref();
                Operation::ReceiveResponse(ReceiveResponseInfo {
                    streams: b.streams.clone(),
                    streams_total: b.streams_total,
                    command_id: cs.and_then(|c| c.command_id.clone()),
                    state: cs.and_then(|c| c.state.as_deref()).map(command_state),
                    exit_code: cs
                        .and_then(|c| c.exit_code.as_deref())
                        .and_then(|v| v.trim().parse().ok()),
                })
            }
            ("Signal", false) => {
                let s = b.signal.clone().unwrap_or_default();
                Operation::Signal(SignalInfo {
                    shell_id,
                    command_id: s.command_id,
                    signal: s.code.as_deref().map(signal_kind),
                })
            }
            ("Signal", true) => Operation::SignalResponse,
            ("Disconnect", response) => Operation::Disconnect { response, shell_id },
            ("Reconnect", response) => Operation::Reconnect { response, shell_id },
            ("Connect", response) => Operation::Connect {
                response,
                shell_id,
                connect_xml: b.connect_xml.clone(),
                connect_xml_truncated: b.connect_xml_truncated,
            },
            _ => unknown(self.header.action.as_deref().unwrap_or_default()),
        }
    }

    /// Upper bound for decoded PowerShell text: the length of the encoded form is a safe cap
    /// (UTF-16 base64 is always longer than its UTF-8 text).
    fn max_decoded_len(&self) -> usize {
        self.body.command_line.as_ref().map_or(0, |c| {
            c.command.as_ref().map_or(0, String::len)
                + c.arguments.iter().map(String::len).sum::<usize>()
        })
    }
}

const fn generic(op: GenericOp, response: bool, resource_uri: Option<String>) -> Operation {
    Operation::Generic(GenericInfo {
        op,
        response,
        resource_uri,
    })
}

fn unknown(action: &str) -> Operation {
    Operation::Unknown {
        action: Some(action.to_owned()),
    }
}

fn split_response(op: &str) -> (&str, bool) {
    op.strip_suffix("Response")
        .map_or((op, false), |o| (o, true))
}

fn command_state(uri: &str) -> CommandState {
    match strip_prefix_ci(uri, STATE_PREFIX) {
        Some(s) if s.eq_ignore_ascii_case("Done") => CommandState::Done,
        Some(s) if s.eq_ignore_ascii_case("Running") => CommandState::Running,
        Some(s) if s.eq_ignore_ascii_case("Pending") => CommandState::Pending,
        _ => CommandState::Other(uri.to_owned()),
    }
}

fn signal_kind(uri: &str) -> SignalKind {
    match strip_prefix_ci(uri, SIGNAL_PREFIX) {
        Some(s) if s.eq_ignore_ascii_case("terminate") => SignalKind::Terminate,
        Some(s) if s.eq_ignore_ascii_case("ctrl_c") => SignalKind::CtrlC,
        Some(s) if s.eq_ignore_ascii_case("ctrl_break") => SignalKind::CtrlBreak,
        _ => SignalKind::Other(uri.to_owned()),
    }
}
